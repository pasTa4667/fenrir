//! Compile bounded local-only CNAME chains off-runtime (Pi-hole local-target semantics).
use crate::PolicyError;
use fenrir_dns_wire::{LocalData, LocalRecord, NameBuf};
use std::collections::{HashMap, HashSet};
#[derive(Debug, Default)]
pub(crate) struct LocalRecords {
    names: HashSet<NameBuf>,
    answers: HashMap<(NameBuf, u16), Vec<LocalRecord>>,
}
impl LocalRecords {
    pub fn compile(records: &[LocalRecord]) -> Result<Self, PolicyError> {
        let mut owners: HashMap<NameBuf, Vec<LocalRecord>> = HashMap::new();
        for r in records {
            let entries = owners.entry(r.name.clone()).or_default();
            if entries
                .iter()
                .any(|e| e.rrtype() == r.rrtype() || e.rrtype() == 5 || r.rrtype() == 5)
            {
                return Err(PolicyError::Config("duplicate or conflicting local record"));
            }
            entries.push(r.clone());
        }
        let mut result = Self {
            names: owners.keys().cloned().collect(),
            answers: HashMap::new(),
        };
        for owner in owners.keys() {
            for qtype in [1, 28, 5, 12, 255] {
                let mut current = owner.clone();
                let mut seen = HashSet::new();
                let mut answer = Vec::new();
                loop {
                    if !seen.insert(current.clone()) || seen.len() > 17 {
                        return Err(PolicyError::Config("cyclic or excessive local CNAME chain"));
                    }
                    let entries = owners
                        .get(&current)
                        .ok_or(PolicyError::Config("local CNAME target is not local"))?;
                    if let Some(alias) = entries.iter().find(|e| e.rrtype() == 5) {
                        answer.push(alias.clone());
                        if let LocalData::Cname(target) = &alias.data {
                            current = target.clone();
                        }
                        if qtype == 5 {
                            break;
                        }
                    } else {
                        answer.extend(
                            entries
                                .iter()
                                .filter(|e| qtype == 255 || qtype == e.rrtype())
                                .cloned(),
                        );
                        break;
                    }
                }
                result.answers.insert((owner.clone(), qtype), answer);
            }
        }
        Ok(result)
    }
    pub fn get(&self, name: &NameBuf, qtype: u16) -> Option<&[LocalRecord]> {
        self.names.contains(name).then(|| {
            self.answers
                .get(&(name.clone(), qtype))
                .map_or(&[][..], Vec::as_slice)
        })
    }
}
