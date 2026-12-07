//! Locators as data: a manifest names each thing the loader needs and the shape of code that finds it. A locator that
//! doesn't resolve to exactly one function fails; several matches is a failure, not a guess. The loader refuses a build
//! where any locator fails rather than hooking the wrong function.
//!
//! The optional `gates` list holds patches that are useful but not required for the plugin engine (the access gate).
//! Its locators may see what the main locators found, and one may be described as the function a caller reaches through a
//! small stub, which is how Phoenix's blocked page and its access read are shaped.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::StrRef;
use crate::pe::{Function, Image};
use crate::xref::XrefIndex;

/// One manifest per build family, kept as JSON next to the loader.
#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub locators: Vec<Locator>,
    /// Patches that may miss without keeping the plugin engine from starting
    #[serde(default)]
    pub gates: Vec<Locator>,
}

/// A name and the constraints that find it. Every constraint given must hold; the result is the functions that satisfy
/// all of them. A locator with no constraints is an error, so a typo can't silently match nothing.
#[derive(Debug, Clone, Deserialize)]
pub struct Locator {
    pub name: String,
    /// Rust `&str` literals the function loads, matched with their length
    #[serde(default)]
    pub uses_str: Vec<String>,
    /// NUL-free byte runs in read-only data the function references, length not checked
    #[serde(default)]
    pub uses_string: Vec<String>,
    /// a source path that one of the function's panic locations ends with
    #[serde(default)]
    pub in_file: Option<String>,
    /// the function a named caller reaches through a small stub
    #[serde(default)]
    pub via_stub: Option<ViaStub>,
}

/// A call path: `caller` calls a small stub, and the stub's first call is the function this locator resolves to.
///
/// Phoenix's blocked page calls the `signed_in && access(..) != 2` stub and then the access read itself. The stub's
/// size and first call tell the read apart from the other functions the page uses.
#[derive(Debug, Clone, Deserialize)]
pub struct ViaStub {
    /// The locator whose direct calls are scanned; it must appear earlier in the manifest
    pub caller: String,
    /// The stub has to fit in this many bytes
    #[serde(default = "default_stub_size")]
    pub max_size: usize,
}

/// A stub no larger than this holds the signed-in check and one call
fn default_stub_size() -> usize {
    64
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Exactly one function: what a locator is for
    Found(Function),
    /// No constraints given
    Empty,
    /// Nothing matched all constraints
    None,
    /// Several matched: the locator needs narrowing
    Many(Vec<Function>),
    /// The locator's `via_stub.caller` didn't resolve, so this one can't either
    Dependency(String),
}

impl Outcome {
    pub fn found(&self) -> Option<Function> {
        match self {
            Outcome::Found(function) => Some(*function),
            _ => None,
        }
    }
}

/// A locator's name paired with what it resolved to
#[derive(Debug, Clone)]
pub struct Resolved<'a> {
    pub name: &'a str,
    pub outcome: Outcome,
}

impl Manifest {
    pub fn parse(json: &str) -> serde_json::Result<Self> {
        serde_json::from_str(json)
    }

    /// Resolves every locator, in order, and only those. The `&str` table is passed in because one pass builds it and
    /// several locators reuse it. A `via_stub` may name an earlier locator; a later one is a `Dependency` miss.
    pub fn resolve<'a>(&'a self, image: &Image<'_>, index: &XrefIndex, table: &[StrRef]) -> Vec<Resolved<'a>> {
        let mut known = BTreeMap::new();
        resolve_list(&self.locators, image, index, table, &mut known)
    }

    /// Resolves the optional gate locators against what `located` already found. They run in manifest order, and a
    /// gate's `via_stub` can name a main locator or an earlier gate.
    pub fn resolve_gates<'a>(&'a self, image: &Image<'_>, index: &XrefIndex, table: &[StrRef], located: &[Resolved<'_>]) -> Vec<Resolved<'a>> {
        let mut known: BTreeMap<String, Function> =
            located.iter().filter_map(|entry| entry.outcome.found().map(|function| (entry.name.to_owned(), function))).collect();
        resolve_list(&self.gates, image, index, table, &mut known)
    }

    /// Resolves against a freshly built index and `&str` table. For a one-off; the loader keeps the index to reuse it.
    pub fn resolve_image<'a>(&'a self, image: &Image<'_>) -> Vec<Resolved<'a>> {
        let index = XrefIndex::build(image);
        let table = image.str_table();
        self.resolve(image, &index, &table)
    }
}

fn resolve_list<'a>(
    locators: &'a [Locator],
    image: &Image<'_>,
    index: &XrefIndex,
    table: &[StrRef],
    known: &mut BTreeMap<String, Function>,
) -> Vec<Resolved<'a>> {
    locators
        .iter()
        .map(|locator| {
            let outcome = locator.resolve(image, index, table, known);
            if let Some(function) = outcome.found() {
                known.insert(locator.name.clone(), function);
            }
            Resolved { name: &locator.name, outcome }
        })
        .collect()
}

impl Locator {
    fn resolve(&self, image: &Image<'_>, index: &XrefIndex, table: &[StrRef], known: &BTreeMap<String, Function>) -> Outcome {
        let mut sets: Vec<BTreeSet<Function>> = Vec::new();
        for text in &self.uses_str {
            sets.push(index.functions_using_str(image, text).into_iter().collect());
        }
        for text in &self.uses_string {
            sets.push(index.functions_using_string(image, text).into_iter().collect());
        }
        if let Some(suffix) = &self.in_file {
            sets.push(index.functions_in_file(image, table, suffix).into_iter().collect());
        }
        if let Some(stub) = &self.via_stub {
            let Some(caller) = known.get(&stub.caller) else {
                return Outcome::Dependency(stub.caller.clone());
            };
            sets.push(calls_through_stub(image, *caller, stub.max_size).into_iter().collect());
        }
        let Some((first, rest)) = sets.split_first() else {
            return Outcome::Empty;
        };
        let hits: Vec<Function> = first.iter().filter(|function| rest.iter().all(|set| set.contains(function))).copied().collect();
        match hits.as_slice() {
            [] => Outcome::None,
            [only] => Outcome::Found(*only),
            _ => Outcome::Many(hits),
        }
    }
}

/// The calls the function makes, in instruction order. Only `call rel32`, the same encoding the cross-reference index
/// records; a direct call to another function inside the caller is what Phoenix's gate code uses.
fn direct_calls(image: &Image<'_>, function: Function) -> Vec<Function> {
    let Some(code) = image.read(function.begin, (function.end - function.begin) as usize) else { return Vec::new() };
    let mut calls = Vec::new();
    for at in 0..code.len().saturating_sub(4) {
        if code[at] != 0xe8 {
            continue;
        }
        let rel = i32::from_le_bytes(code[at + 1..at + 5].try_into().expect("4 bytes"));
        let Ok(target) = u32::try_from(function.begin as i64 + at as i64 + 5 + rel as i64) else { continue };
        let target = image.through_thunks(target);
        if let Some(callee) = image.function_containing(target) {
            calls.push(callee);
        }
    }
    calls
}

/// The functions a caller reaches as the second of two consecutive calls, where the first callee is a stub no larger
/// than `max_size` whose own first call is the second. A function is returned once even if several stubs reach it.
fn calls_through_stub(image: &Image<'_>, caller: Function, max_size: usize) -> Vec<Function> {
    let calls = direct_calls(image, caller);
    let mut reads = BTreeSet::new();
    for pair in calls.windows(2) {
        let (stub, read) = (pair[0], pair[1]);
        if stub == read || (stub.end - stub.begin) as usize > max_size {
            continue;
        }
        if direct_calls(image, stub).first() == Some(&read) {
            reads.insert(read);
        }
    }
    reads.into_iter().collect()
}

/// The resolved functions by name, or the names that didn't resolve to exactly one. The gate the loader uses: all or
/// nothing.
pub fn resolve_all<'a>(manifest: &'a Manifest, image: &Image<'_>, index: &XrefIndex, table: &[StrRef]) -> Result<Vec<(&'a str, Function)>, Vec<&'a str>> {
    let resolved = manifest.resolve(image, index, table);
    let failed: Vec<&str> = resolved.iter().filter(|entry| entry.outcome.found().is_none()).map(|entry| entry.name).collect();
    if failed.is_empty() {
        Ok(resolved.into_iter().filter_map(|entry| entry.outcome.found().map(|function| (entry.name, function))).collect())
    } else {
        Err(failed)
    }
}
