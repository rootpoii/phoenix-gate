//! Just enough PE32+ to find sections and function bounds, from a file on disk or an image mapped in memory.

use std::fmt;

const SCN_CODE: u32 = 0x20;
const SCN_EXECUTE: u32 = 0x2000_0000;
const SCN_WRITE: u32 = 0x8000_0000;
const UNW_FLAG_CHAININFO: u8 = 0x4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    NotPe(&'static str),
    Truncated(&'static str),
    NotX64(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotPe(what) => write!(f, "not a PE image: {what}"),
            Error::Truncated(what) => write!(f, "the image ends inside its {what}"),
            Error::NotX64(machine) => write!(f, "machine {machine:#x} isn't x86-64"),
        }
    }
}

impl std::error::Error for Error {}

/// File: section data sits at PointerToRawData. Mapped: the loader already put it at its RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    File,
    Mapped,
}

#[derive(Debug, Clone)]
pub struct Section<'a> {
    pub name: String,
    pub rva: u32,
    pub data: &'a [u8],
    pub characteristics: u32,
}

impl Section<'_> {
    pub fn is_code(&self) -> bool {
        self.characteristics & (SCN_CODE | SCN_EXECUTE) != 0
    }

    /// Read-only data: where string literals live
    pub fn is_constant_data(&self) -> bool {
        !self.is_code() && self.characteristics & SCN_WRITE == 0
    }

    pub fn contains(&self, rva: u32) -> bool {
        rva >= self.rva && ((rva - self.rva) as usize) < self.data.len()
    }
}

/// A function's first chunk, from the exception table
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Function {
    pub begin: u32,
    pub end: u32,
    /// A leaf function has no exception-table entry: its bounds come from the padding around it
    pub guessed: bool,
}

#[derive(Debug, Clone, Copy)]
struct RuntimeFunction {
    begin: u32,
    end: u32,
    unwind: u32,
}

pub struct Image<'a> {
    pub image_base: u64,
    pub sections: Vec<Section<'a>>,
    functions: Vec<RuntimeFunction>,
}

fn u16_at(bytes: &[u8], at: usize, what: &'static str) -> Result<u16, Error> {
    bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or(Error::Truncated(what))
}

fn u32_at(bytes: &[u8], at: usize, what: &'static str) -> Result<u32, Error> {
    bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or(Error::Truncated(what))
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8], layout: Layout) -> Result<Self, Error> {
        if bytes.get(..2) != Some(b"MZ") {
            return Err(Error::NotPe("no MZ header"));
        }
        let pe = u32_at(bytes, 0x3c, "DOS header")? as usize;
        if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
            return Err(Error::NotPe("no PE signature"));
        }
        let machine = u16_at(bytes, pe + 4, "COFF header")?;
        if machine != 0x8664 {
            return Err(Error::NotX64(machine));
        }
        let section_count = u16_at(bytes, pe + 6, "COFF header")? as usize;
        let optional_size = u16_at(bytes, pe + 20, "COFF header")? as usize;
        let optional = pe + 24;
        if u16_at(bytes, optional, "optional header")? != 0x20b {
            return Err(Error::NotPe("not PE32+"));
        }
        let image_base = bytes.get(optional + 24..optional + 32).ok_or(Error::Truncated("optional header"))?;
        let image_base = u64::from_le_bytes(image_base.try_into().expect("8 bytes"));
        let directories = u32_at(bytes, optional + 108, "optional header")? as usize;

        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let header = optional + optional_size + index * 40;
            let raw_name = bytes.get(header..header + 8).ok_or(Error::Truncated("section table"))?;
            let name = String::from_utf8_lossy(raw_name).trim_end_matches('\0').to_owned();
            let virtual_size = u32_at(bytes, header + 8, "section table")? as usize;
            let rva = u32_at(bytes, header + 12, "section table")?;
            let raw_size = u32_at(bytes, header + 16, "section table")? as usize;
            let raw_pointer = u32_at(bytes, header + 20, "section table")? as usize;
            let characteristics = u32_at(bytes, header + 36, "section table")?;
            let mapped_size = if virtual_size == 0 { raw_size } else { virtual_size };
            let (start, length) = match layout {
                Layout::File => (raw_pointer, raw_size.min(mapped_size)),
                Layout::Mapped => (rva as usize, mapped_size),
            };
            let data = bytes.get(start..start + length).ok_or(Error::Truncated("section data"))?;
            sections.push(Section { name, rva, data, characteristics });
        }

        let mut image = Image { image_base, sections, functions: Vec::new() };
        if directories > 3 {
            let exception_rva = u32_at(bytes, optional + 112 + 3 * 8, "data directories")?;
            let exception_size = u32_at(bytes, optional + 112 + 3 * 8 + 4, "data directories")? as usize;
            if let Some(table) = image.read(exception_rva, exception_size) {
                image.functions = table
                    .as_chunks::<12>()
                    .0
                    .iter()
                    .map(|entry| RuntimeFunction {
                        begin: u32::from_le_bytes(entry[0..4].try_into().expect("4 bytes")),
                        end: u32::from_le_bytes(entry[4..8].try_into().expect("4 bytes")),
                        unwind: u32::from_le_bytes(entry[8..12].try_into().expect("4 bytes")),
                    })
                    .collect();
            }
        }
        Ok(image)
    }

    /// `length` bytes at `rva`, if one section holds them all
    pub fn read(&self, rva: u32, length: usize) -> Option<&'a [u8]> {
        let section = self.sections.iter().find(|section| section.contains(rva))?;
        let at = (rva - section.rva) as usize;
        section.data.get(at..at + length)
    }

    pub fn function_count(&self) -> usize {
        self.functions.len()
    }

    /// The function `rva` is in. A split-off chunk (cold path, funclet) resolves to the function it belongs to.
    pub fn function_containing(&self, rva: u32) -> Option<Function> {
        let next = self.functions.partition_point(|entry| entry.begin <= rva);
        let Some(mut entry) = next.checked_sub(1).map(|at| self.functions[at]).filter(|entry| rva < entry.end) else {
            return self.leaf_containing(rva, next);
        };
        // Chained unwind info points at the parent entry; bounded so a malformed table can't loop
        for _ in 0..32 {
            match self.chained_parent(entry.unwind) {
                Some(parent) => entry = parent,
                None => break,
            }
        }
        Some(Function { begin: entry.begin, end: entry.end, guessed: false })
    }

    /// Between two table entries. Compilers start functions 16-byte aligned after a `ret` or int3 (0xCC) padding, so
    /// the leaf begins at the last such boundary before `rva` and ends at the first `ret` that reaches one after it.
    fn leaf_containing(&self, rva: u32, next: usize) -> Option<Function> {
        let section = self.sections.iter().find(|section| section.is_code() && section.contains(rva))?;
        let section_end = section.rva + section.data.len() as u32;
        let floor = next.checked_sub(1).map_or(section.rva, |at| self.functions[at].end).max(section.rva);
        let ceiling = self.functions.get(next).map_or(section_end, |entry| entry.begin).min(section_end);
        let byte = |at: u32| section.data[(at - section.rva) as usize];
        let boundary = |at: u32| at == floor || (at.is_multiple_of(16) && matches!(byte(at - 1), 0xcc | 0xc3));

        let mut begin = rva & !15;
        while begin > floor && !boundary(begin) {
            begin -= 16;
        }
        let begin = begin.max(floor);
        let end = (rva..ceiling).find(|&at| byte(at) == 0xc3 && (at + 1 == ceiling || (at + 1) % 16 == 0 || byte(at + 1) == 0xcc))?;
        Some(Function { begin, end: end + 1, guessed: true })
    }

    fn chained_parent(&self, unwind: u32) -> Option<RuntimeFunction> {
        let header = self.read(unwind, 4)?;
        if (header[0] >> 3) & UNW_FLAG_CHAININFO == 0 {
            return None;
        }
        let codes = (header[2] as u32 + 1) & !1;
        let parent = self.read(unwind + 4 + codes * 2, 12)?;
        Some(RuntimeFunction {
            begin: u32::from_le_bytes(parent[0..4].try_into().ok()?),
            end: u32::from_le_bytes(parent[4..8].try_into().ok()?),
            unwind: u32::from_le_bytes(parent[8..12].try_into().ok()?),
        })
    }
}
