//! Finds code in a client build without fixed offsets: by the strings it uses, the calls it makes and byte patterns
//! with wildcards. Every lookup returns all matches, so a locator can insist on exactly one.

mod locator;
mod pe;
mod xref;

use std::collections::BTreeSet;
use std::fmt;

pub use locator::{Locator, Manifest, Outcome, Resolved, ViaStub, resolve_all};
pub use pe::{Error, Function, Image, Layout, Section};
pub use xref::XrefIndex;

/// Bytes with wildcards, written like `48 8D 05 ?? ?? ?? ??`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern(Vec<Option<u8>>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError(String);

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bad pattern: {}", self.0)
    }
}

impl std::error::Error for PatternError {}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self, PatternError> {
        let bytes = text
            .split_whitespace()
            .map(|token| match token {
                "?" | "??" => Ok(None),
                hex => u8::from_str_radix(hex, 16).map(Some).map_err(|_| PatternError(format!("{hex:?} isn't a byte or ??"))),
            })
            .collect::<Result<Vec<_>, _>>()?;
        match bytes.iter().position(Option::is_some) {
            Some(_) => Ok(Pattern(bytes)),
            None => Err(PatternError("it needs at least one fixed byte".into())),
        }
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Offsets in `haystack` where the pattern matches
    pub fn find_in(&self, haystack: &[u8]) -> Vec<usize> {
        let (anchor, first) = self.0.iter().enumerate().find_map(|(at, byte)| byte.map(|b| (at, b))).expect("parse keeps a fixed byte");
        if haystack.len() < self.0.len() {
            return Vec::new();
        }
        (0..=haystack.len() - self.0.len())
            .filter(|&start| haystack[start + anchor] == first && self.0.iter().zip(&haystack[start..]).all(|(want, got)| want.is_none_or(|want| want == *got)))
            .collect()
    }
}

/// Whether `value` is moved in as a 32-bit immediate within 24 bytes of `start..end`
pub(crate) fn loads_immediate_near(data: &[u8], start: usize, end: usize, value: u32) -> bool {
    let from = start.saturating_sub(24).max(1);
    let to = (end + 24).min(data.len());
    let needle = value.to_le_bytes();
    (from..to.saturating_sub(3)).filter(|&at| data[at..at + 4] == needle).any(|at| {
        // mov r32, imm32 (B8+r)
        (0xb8..=0xbf).contains(&data[at - 1])
            // mov r/m, imm32 (C7 /0): register 2 bytes back, [rbp+d8] 3, [rsp+d8] 4, [rbp+d32] 6, [rsp+d32] 7
            || [2, 3, 4, 6, 7].iter().any(|&back| at >= back && data[at - back] == 0xc7)
    })
}

/// x86-64 opcodes whose ModRM operand can be `[rip+disp32]` with nothing after the displacement
pub(crate) const RIP_OPCODES: [&[u8]; 6] = [&[0x8d], &[0x8b], &[0x89], &[0x0f, 0x10], &[0x0f, 0x11], &[0x0f, 0x28]];

/// Longest length accepted for a `&str` in data, to keep random bytes out of `str_table`
const MAX_STR: u64 = 8192;

/// A Rust `&str` stored in data: the text, its length, and where the pointer and length pair sits
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StrRef {
    pub text: u32,
    pub length: u32,
    pub pointer: u32,
}

impl<'a> Image<'a> {
    fn code_sections(&self) -> impl Iterator<Item = &Section<'_>> {
        self.sections.iter().filter(|section| section.is_code())
    }

    /// RVAs of `pattern` in code
    pub fn find_code(&self, pattern: &Pattern) -> Vec<u32> {
        self.code_sections().flat_map(|section| pattern.find_in(section.data).into_iter().map(move |at| section.rva + at as u32)).collect()
    }

    /// RVAs where `text` sits in read-only data
    pub fn find_string(&self, text: &str) -> Vec<u32> {
        let needle = text.as_bytes();
        if needle.is_empty() {
            return Vec::new();
        }
        self.sections
            .iter()
            .filter(|section| section.is_constant_data())
            .flat_map(|section| {
                section.data.windows(needle.len()).enumerate().filter(move |(_, window)| *window == needle).map(move |(at, _)| section.rva + at as u32)
            })
            .collect()
    }

    /// Instructions that load or take the address of `target` RIP-relatively (lea, mov, movups/movaps), as the RVA
    /// of each instruction's first byte (its REX prefix, if it has one)
    pub fn references_to(&self, target: u32) -> Vec<u32> {
        self.rip_references(target).into_iter().map(|(section, start, _)| section.rva + start as u32).collect()
    }

    /// (section, start, end) of each RIP-relative reference to `target`, as offsets in the section
    fn rip_references(&self, target: u32) -> Vec<(&Section<'_>, usize, usize)> {
        let mut found = Vec::new();
        for section in self.code_sections() {
            let data = section.data;
            for at in 2..data.len().saturating_sub(3) {
                let disp = i32::from_le_bytes(data[at..at + 4].try_into().expect("4 bytes"));
                let next = section.rva as i64 + at as i64 + 4;
                if next + disp as i64 != target as i64 || data[at - 1] & 0xc7 != 0x05 {
                    continue;
                }
                let opcode = RIP_OPCODES.iter().find(|opcode| at > opcode.len() && data[at - 1 - opcode.len()..at - 1] == ***opcode);
                if let Some(opcode) = opcode {
                    let mut start = at - 1 - opcode.len();
                    if start > 0 && (0x40..=0x4f).contains(&data[start - 1]) {
                        start -= 1;
                    }
                    found.push((section, start, at + 4));
                }
            }
        }
        found
    }

    /// `call rel32` instructions that go to `target`
    pub fn calls_to(&self, target: u32) -> Vec<u32> {
        let mut found = Vec::new();
        for section in self.code_sections() {
            let data = section.data;
            for at in 0..data.len().saturating_sub(4) {
                if data[at] != 0xe8 {
                    continue;
                }
                let rel = i32::from_le_bytes(data[at + 1..at + 5].try_into().expect("4 bytes"));
                if section.rva as i64 + at as i64 + 5 + rel as i64 == target as i64 {
                    found.push(section.rva + at as u32);
                }
            }
        }
        found
    }

    /// Every function that uses the string `text`, each once
    pub fn functions_using_string(&self, text: &str) -> Vec<Function> {
        let functions: BTreeSet<Function> =
            self.find_string(text).into_iter().flat_map(|rva| self.references_to(rva)).filter_map(|reference| self.function_containing(reference)).collect();
        functions.into_iter().collect()
    }

    /// Like `functions_using_string`, for Rust `&str` literals. Rust strings aren't NUL-terminated, so a literal that
    /// starts another one shares its address ("MESSAGE" inside "MESSAGE_CREATE"); this also wants the string's
    /// length loaded as an immediate next to the pointer, which tells them apart.
    pub fn functions_using_str(&self, text: &str) -> Vec<Function> {
        let Ok(length) = u32::try_from(text.len()) else { return Vec::new() };
        let functions: BTreeSet<Function> = self
            .find_string(text)
            .into_iter()
            .flat_map(|rva| self.rip_references(rva))
            .filter(|&(section, start, end)| loads_immediate_near(section.data, start, end, length))
            .filter_map(|(section, start, _)| self.function_containing(section.rva + start as u32))
            .collect();
        functions.into_iter().collect()
    }

    /// Every Rust `&str` the image holds as a pointer and length in its data, found in one pass. Code loads the pair,
    /// not the text, so these are invisible to a plain reference search. Every `panic!` site has one, naming its source
    /// file, which makes them the way to find the functions of a given file.
    pub fn str_table(&self) -> Vec<StrRef> {
        let mut found = Vec::new();
        for section in self.sections.iter().filter(|section| !section.is_code()) {
            let data = section.data;
            for at in (0..data.len().saturating_sub(16)).step_by(8) {
                let address = u64::from_le_bytes(data[at..at + 8].try_into().expect("8 bytes"));
                let length = u64::from_le_bytes(data[at + 8..at + 16].try_into().expect("8 bytes"));
                if !(1..=MAX_STR).contains(&length) || address < self.image_base {
                    continue;
                }
                let Ok(text) = u32::try_from(address - self.image_base) else { continue };
                if self.read(text, length as usize).is_some() {
                    found.push(StrRef { text, length: length as u32, pointer: section.rva + at as u32 });
                }
            }
        }
        found
    }

    /// The text a `StrRef` points at, if it is valid UTF-8
    pub fn str_text(&self, entry: &StrRef) -> Option<&'a str> {
        std::str::from_utf8(self.read(entry.text, entry.length as usize)?).ok()
    }

    /// Every function that loads one of `table`'s strings whose text ends with `suffix`, each once. A panic location's
    /// path carries the whole build directory in front of it, so matching the tail is what finds a source file.
    pub fn functions_in_file(&self, table: &[StrRef], suffix: &str) -> Vec<Function> {
        let functions: BTreeSet<Function> = table
            .iter()
            .filter(|entry| self.str_text(entry).is_some_and(|text| text.ends_with(suffix)))
            .flat_map(|entry| self.references_to(entry.pointer))
            .filter_map(|reference| self.function_containing(reference))
            .collect();
        functions.into_iter().collect()
    }

    /// Every function that calls the function starting at `target`, each once
    pub fn callers_of(&self, target: u32) -> Vec<Function> {
        let functions: BTreeSet<Function> = self.calls_to(target).into_iter().filter_map(|call| self.function_containing(call)).collect();
        functions.into_iter().collect()
    }

    /// Follows `jmp rel32` thunks (incremental linking, import stubs) to the code they lead to
    pub fn through_thunks(&self, mut rva: u32) -> u32 {
        for _ in 0..8 {
            match self.read(rva, 5) {
                Some([0xe9, rel @ ..]) => {
                    let rel = i32::from_le_bytes(rel.try_into().expect("4 bytes"));
                    rva = (rva as i64 + 5 + rel as i64) as u32;
                }
                _ => break,
            }
        }
        rva
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_parse_and_match_with_wildcards() {
        let pattern = Pattern::parse("48 8D ?? 01").unwrap();
        assert_eq!(pattern.len(), 4);
        assert_eq!(pattern.find_in(&[0x00, 0x48, 0x8d, 0x77, 0x01, 0x48, 0x8d, 0x00, 0x02]), [1]);
        assert_eq!(Pattern::parse("?? ??"), Err(PatternError("it needs at least one fixed byte".into())));
        assert!(Pattern::parse("48 GG").is_err());
        assert!(Pattern::parse("48 8D 05 00 00").unwrap().find_in(&[0x48]).is_empty());
    }

    #[test]
    fn rejects_what_isnt_an_x64_pe() {
        assert_eq!(Image::parse(b"hello", Layout::File).err(), Some(Error::NotPe("no MZ header")));
        let mut fake = vec![0u8; 0x100];
        fake[..2].copy_from_slice(b"MZ");
        fake[0x3c] = 0x40;
        assert_eq!(Image::parse(&fake, Layout::File).err(), Some(Error::NotPe("no PE signature")));
        fake[0x40..0x44].copy_from_slice(b"PE\0\0");
        fake[0x44..0x46].copy_from_slice(&0x14cu16.to_le_bytes());
        assert_eq!(Image::parse(&fake, Layout::File).err(), Some(Error::NotX64(0x14c)));
    }
}
