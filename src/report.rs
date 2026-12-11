// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2026 Michael Büsch <m@bues.ch>

use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};
use time::{UtcDateTime, format_description::parse_strftime_borrowed};

pub mod command;
pub mod file;
pub mod mail;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ReportEntry {
    pub path: PathBuf,
    pub vulnerable: bool,
    pub json: String,
    pub json_pretty: String,
}

#[derive(Deserialize)]
struct AuditResult {
    vulnerabilities: Vulnerabilities,
}

#[derive(Deserialize)]
struct Vulnerabilities {
    list: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct Vulnerability {
    advisory: Advisory,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Advisory {
    package: String,
    id: String,
    title: String,
    url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Report {
    stamp: UtcDateTime,
    entries: Vec<ReportEntry>,
    messages: Vec<String>,
    failed: bool,
    vulnerable: bool,
}

impl Report {
    pub fn new() -> Self {
        Self {
            stamp: UtcDateTime::now(),
            entries: Vec::with_capacity(32),
            messages: Vec::with_capacity(8),
            failed: false,
            vulnerable: false,
        }
    }

    pub fn add(&mut self, entry: ReportEntry) {
        self.vulnerable |= entry.vulnerable;
        self.entries.push(entry);
    }

    pub fn add_message(&mut self, msg: String) {
        self.messages.push(msg);
    }

    pub fn entries(&self) -> &[ReportEntry] {
        &self.entries
    }

    pub fn messages(&self) -> &[String] {
        &self.messages
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn fail(&self, message: String) -> Self {
        let mut this = self.clone();
        this.failed = true;
        this.add_message(message);
        this
    }

    pub fn vulnerable(&self) -> bool {
        self.vulnerable
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let format =
            parse_strftime_borrowed("%Y-%m-%d %H:%M:%S %z").map_err(|_| std::fmt::Error)?;
        let date = self.stamp.format(&format).map_err(|_| std::fmt::Error)?;

        // Summary
        writeln!(f, "[{date}]")?;
        if self.failed() {
            writeln!(f, "Audit FAILED.")?;
        } else {
            writeln!(f, "Audited programs:")?;
            for entry in self.entries() {
                writeln!(
                    f,
                    "  {}: {}",
                    entry.path.display(),
                    if entry.vulnerable { "VULNERABLE" } else { "Ok" }
                )?;
            }
            writeln!(f)?;
        }

        // Log messages
        for msg in self.messages() {
            writeln!(f, "{msg}")?;
        }

        if !self.failed() {
            // Vulnerability summary
            let mut vulnerabilities: BTreeMap<Advisory, BTreeSet<&std::path::Path>> =
                BTreeMap::new();
            let mut errors = vec![];
            for entry in self.entries().iter().filter(|e| e.vulnerable) {
                match serde_json::from_str::<AuditResult>(&entry.json) {
                    Ok(result) if result.vulnerabilities.list.is_empty() => {
                        errors.push(format!(
                            "{}: vulnerability list is empty",
                            entry.path.display()
                        ));
                    }
                    Ok(result) => {
                        for vulnerability in result.vulnerabilities.list {
                            vulnerabilities
                                .entry(vulnerability.advisory)
                                .or_default()
                                .insert(&entry.path);
                        }
                    }
                    Err(error) => {
                        errors.push(format!("{}: {error}", entry.path.display()));
                    }
                }
            }
            if !vulnerabilities.is_empty() {
                writeln!(f, "\nVulnerable crates:")?;
                for (advisory, programs) in vulnerabilities {
                    writeln!(f, "  Package:  {}", advisory.package)?;
                    writeln!(f, "  Title:    {}", advisory.title)?;
                    writeln!(f, "  ID:       {}", advisory.id)?;
                    let url = advisory.url.as_deref().unwrap_or("(not provided)");
                    writeln!(f, "  URL:      {url}")?;
                    write!(f, "  Programs: ")?;
                    for (i, program) in programs.iter().enumerate() {
                        let pfx = if i > 0 { ", " } else { "" };
                        write!(f, "{pfx}{}", program.display())?;
                    }
                    writeln!(f)?;
                    writeln!(f)?;
                }
            }
            for error in errors {
                writeln!(f, "  WARNING: Could not summarize {error}")?;
            }

            // Vulnerability details
            for entry in self.entries().iter().filter(|e| e.vulnerable) {
                writeln!(f, "\n\n{}:\n{}", entry.path.display(), entry.json_pretty)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_formatting() {
        let report = Report::new();
        let rendered = format!("{report}");
        assert!(rendered.starts_with('['));
        assert!(rendered.contains("Audited programs:\n"));
    }
}

// vim: ts=4 sw=4 expandtab
