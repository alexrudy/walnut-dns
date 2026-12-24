use core::fmt;
use std::sync::Arc;

use walnut_proto::rr::{Name, RecordType};

use walnut_proto::rr::{Record, RecordSet, RecordSetIter};

use super::LookupError;

/// How a query for type `ANY` is answered.
///
/// [RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482) lets authoritative servers
/// decline to return every RRset at a name, because ANY responses are large, are useful for
/// amplification attacks, and have no well defined semantics for resolvers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnyPolicy {
    /// Return every RRset at the queried name (RFC 1035 behavior).
    #[default]
    Full,

    /// Return a single RRset from the queried name (RFC 8482 section 4.1).
    Minimal,

    /// Return a synthesized HINFO record, `"RFC8482" ""` (RFC 8482 section 4.2).
    Hinfo,

    /// Refuse to answer with `NOTIMP` (RFC 8482 section 4.3).
    #[serde(alias = "notimp")]
    NotImp,
}

impl AnyPolicy {
    /// All of the policy names, as accepted by [`FromStr`](std::str::FromStr).
    pub const NAMES: [&'static str; 4] = ["full", "minimal", "hinfo", "notimp"];
}

impl std::fmt::Display for AnyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            AnyPolicy::Full => "full",
            AnyPolicy::Minimal => "minimal",
            AnyPolicy::Hinfo => "hinfo",
            AnyPolicy::NotImp => "notimp",
        })
    }
}

impl std::str::FromStr for AnyPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "full" => Ok(AnyPolicy::Full),
            "minimal" => Ok(AnyPolicy::Minimal),
            "hinfo" => Ok(AnyPolicy::Hinfo),
            "notimp" => Ok(AnyPolicy::NotImp),
            other => Err(format!(
                "unknown ANY policy {other:?}, expected one of: {}",
                Self::NAMES.join(", ")
            )),
        }
    }
}

#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct LookupOptions {
    /// Whether to enable DNSSEC validation.
    pub dnssec_ok: bool,

    /// How to answer queries for type ANY.
    pub any_policy: AnyPolicy,
}

impl LookupOptions {
    pub fn for_dnssec(dnssec_ok: bool) -> Self {
        Self {
            dnssec_ok,
            ..Self::default()
        }
    }

    /// Set the policy for answering ANY queries.
    pub fn with_any_policy(mut self, any_policy: AnyPolicy) -> Self {
        self.any_policy = any_policy;
        self
    }

    pub fn dnssec_ok(&self) -> bool {
        self.dnssec_ok
    }

    pub fn any_policy(&self) -> AnyPolicy {
        self.any_policy
    }
}

/// The result of a DNS lookup, containing the matched records and any additional data.
#[derive(Debug, Clone)]
pub struct LookupRecords {
    options: LookupOptions,
    kind: LookupKind,
    proofs: Vec<Arc<RecordSet>>,
}

impl Default for LookupRecords {
    fn default() -> Self {
        Self::empty()
    }
}

impl LookupRecords {
    pub fn empty() -> Self {
        Self {
            options: LookupOptions::default(),
            kind: LookupKind::Empty,
            proofs: Vec::new(),
        }
    }

    pub fn records(answers: Vec<Arc<RecordSet>>, options: LookupOptions) -> Self {
        Self {
            options,
            kind: LookupKind::Records {
                answers,
                additionals: None,
            },
            proofs: Vec::new(),
        }
    }

    pub fn answers(
        answers: Vec<Arc<RecordSet>>,
        additionals: Vec<Arc<RecordSet>>,
        options: LookupOptions,
    ) -> Self {
        Self {
            options,
            kind: LookupKind::Records {
                answers,
                additionals: Some(additionals),
            },
            proofs: Vec::new(),
        }
    }

    pub fn set_additionals(&mut self, additional: Vec<Arc<RecordSet>>) {
        if let LookupKind::Records { additionals, .. } = &mut self.kind {
            *additionals = Some(additional);
        }
    }

    /// Records for the authority section which back up this result: the NSEC or NSEC3
    /// records of a signed zone, the DS of a referral, and the SOA when a CNAME chain
    /// ends at something which does not exist.
    pub fn proofs(&self) -> &[Arc<RecordSet>] {
        &self.proofs
    }

    /// Set the [`proofs`](Self::proofs) of this result.
    pub fn set_proofs(&mut self, proofs: Vec<Arc<RecordSet>>) {
        self.proofs = proofs;
    }

    pub fn soa(soa: Arc<RecordSet>, options: LookupOptions) -> Self {
        Self {
            options,
            kind: LookupKind::SOA(soa),
            proofs: Vec::new(),
        }
    }

    pub fn axfr(soa: Arc<RecordSet>, records: Vec<Arc<RecordSet>>, options: LookupOptions) -> Self {
        Self {
            options,
            kind: LookupKind::AXFR { soa, records },
            proofs: Vec::new(),
        }
    }

    /// A referral to the nameservers of a delegated child zone.
    ///
    /// `ns` is the NS RRset at the zone cut, and `glue` holds the address records
    /// for those nameservers which this zone knows about.
    pub fn referral(ns: Arc<RecordSet>, glue: Vec<Arc<RecordSet>>, options: LookupOptions) -> Self {
        Self {
            options,
            kind: LookupKind::Referral { ns, glue },
            proofs: Vec::new(),
        }
    }

    /// Whether this result is a referral to a delegated zone, rather than an answer.
    pub fn is_referral(&self) -> bool {
        matches!(self.kind, LookupKind::Referral { .. })
    }

    /// Split a referral into its NS RRset and glue records.
    pub fn into_referral(self) -> Option<(Arc<RecordSet>, Vec<Arc<RecordSet>>)> {
        match self.kind {
            LookupKind::Referral { ns, glue } => Some((ns, glue)),
            _ => None,
        }
    }

    pub fn any(rrsets: Vec<Arc<RecordSet>>, query_name: Name, options: LookupOptions) -> Self {
        Self {
            options,
            kind: LookupKind::ANY { rrsets, query_name },
            proofs: Vec::new(),
        }
    }

    pub fn lookup_options(&self) -> &LookupOptions {
        &self.options
    }

    pub fn len(&self) -> usize {
        match &self.kind {
            LookupKind::Empty => 0,
            LookupKind::Records {
                answers,
                additionals,
            } => {
                answers.iter().map(|rrset| rrset.len()).sum::<usize>()
                    + additionals
                        .as_ref()
                        .map_or(0, |a| a.iter().map(|rrset| rrset.len()).sum())
            }
            LookupKind::SOA(_) => 1,
            LookupKind::Referral { .. } => self.iter().count(),
            LookupKind::AXFR { .. } => self.iter().count(),
            LookupKind::ANY { .. } => self.iter().count(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn unwrap_record(&self) -> Option<Arc<RecordSet>> {
        match &self.kind {
            LookupKind::Empty => None,
            LookupKind::Records { answers, .. } => answers.first().cloned(),
            LookupKind::SOA(soa) => Some(soa.clone()),
            LookupKind::Referral { ns, .. } => Some(ns.clone()),
            LookupKind::AXFR { soa, .. } => Some(soa.clone()),
            LookupKind::ANY { .. } => None,
        }
    }

    pub fn unwrap_records(&self) -> Option<Vec<Arc<RecordSet>>> {
        match &self.kind {
            LookupKind::Empty => None,
            LookupKind::Records { answers, .. } => Some(answers.clone()),
            LookupKind::SOA(_) => None,
            LookupKind::Referral { ns, .. } => Some(vec![ns.clone()]),
            LookupKind::AXFR { records, .. } => Some(records.clone()),
            LookupKind::ANY { .. } => None,
        }
    }

    pub fn iter(&self) -> LookupRecordIter<'_> {
        self.into_iter()
    }

    pub fn take_additionals(&mut self) -> Option<Vec<Arc<RecordSet>>> {
        match &mut self.kind {
            LookupKind::Empty => None,
            LookupKind::Records { additionals, .. } => additionals.take(),
            LookupKind::SOA(_) => None,
            LookupKind::Referral { .. } => None,
            LookupKind::AXFR { .. } => None,
            LookupKind::ANY { .. } => None,
        }
    }
}

/// The kind of lookup result, indicating the type of data returned.
#[derive(Debug, Clone)]
enum LookupKind {
    Empty,
    Records {
        answers: Vec<Arc<RecordSet>>,
        additionals: Option<Vec<Arc<RecordSet>>>,
    },

    #[allow(clippy::upper_case_acronyms)]
    SOA(Arc<RecordSet>),

    /// A delegation to a child zone: the NS RRset at the cut, and glue for it.
    Referral {
        ns: Arc<RecordSet>,
        glue: Vec<Arc<RecordSet>>,
    },

    #[allow(clippy::upper_case_acronyms)]
    AXFR {
        soa: Arc<RecordSet>,
        records: Vec<Arc<RecordSet>>,
    },

    #[allow(clippy::upper_case_acronyms)]
    ANY {
        rrsets: Vec<Arc<RecordSet>>,
        query_name: Name,
    },
}

impl<'r> IntoIterator for &'r LookupRecords {
    type Item = &'r Record;
    type IntoIter = LookupRecordIter<'r>;

    fn into_iter(self) -> Self::IntoIter {
        match &self.kind {
            LookupKind::Empty => LookupRecordIter {
                inner: LookupIter::Empty,
            },
            LookupKind::SOA(record) | LookupKind::Referral { ns: record, .. } => LookupRecordIter {
                inner: LookupIter::Records(RrsetRecordsIter::new(vec![
                    record.records(self.options.dnssec_ok),
                ])),
            },
            LookupKind::Records {
                answers,
                additionals: _,
            } => LookupRecordIter {
                inner: LookupIter::Records(RrsetRecordsIter::new(
                    answers
                        .iter()
                        .rev()
                        .map(|rrset| rrset.records(self.options.dnssec_ok))
                        .collect(),
                )),
            },
            // A transfer is a copy of the zone, signatures and all, DO or not.
            LookupKind::AXFR { soa, records } => LookupRecordIter {
                inner: LookupIter::AXFRRecords {
                    soa_start: Some(soa.records(true)),
                    records: RrsetRecordsIter::new(
                        records
                            .iter()
                            .rev()
                            .map(|rrset| rrset.records(true))
                            .collect(),
                    ),
                    soa_end: Some(soa.records(true)),
                },
            },
            LookupKind::ANY { rrsets, query_name } => LookupRecordIter {
                inner: LookupIter::AnyRecords {
                    records: RrsetRecordsIter::new(
                        rrsets
                            .iter()
                            .rev()
                            .map(|rrset| rrset.records(self.options.dnssec_ok))
                            .collect(),
                    ),
                    query_name: query_name.clone(),
                },
            },
        }
    }
}

pub struct RrsetRecordsIter<'r> {
    records: Vec<RecordSetIter<'r>>,
    current: Option<RecordSetIter<'r>>,
}

impl<'r> RrsetRecordsIter<'r> {
    pub fn new(records: Vec<RecordSetIter<'r>>) -> Self {
        Self {
            records,
            current: None,
        }
    }
}

impl<'r> Iterator for RrsetRecordsIter<'r> {
    type Item = &'r Record;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(record) = self.current.as_mut().and_then(Iterator::next) {
                return Some(record);
            }

            self.current = self.records.pop();
            self.current.as_ref()?;
        }
    }
}

enum LookupIter<'r> {
    Empty,
    Records(RrsetRecordsIter<'r>),
    AXFRRecords {
        soa_start: Option<RecordSetIter<'r>>,
        records: RrsetRecordsIter<'r>,
        soa_end: Option<RecordSetIter<'r>>,
    },
    AnyRecords {
        records: RrsetRecordsIter<'r>,
        query_name: Name,
    },
}

/// An iterator over the records in a lookup result.
pub struct LookupRecordIter<'r> {
    inner: LookupIter<'r>,
}

impl<'r> Iterator for LookupRecordIter<'r> {
    type Item = &'r Record;

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            LookupIter::Empty => None,
            LookupIter::Records(records) => records.next(),
            LookupIter::AXFRRecords {
                soa_start,
                records,
                soa_end,
            } => loop {
                if let Some(soa) = soa_start.as_mut().and_then(Iterator::next) {
                    return Some(soa);
                }

                if let Some(record) = records.next() {
                    if record.record_type() == RecordType::SOA {
                        continue;
                    }
                    return Some(record);
                }

                if let Some(soa) = soa_end.as_mut().and_then(Iterator::next) {
                    return Some(soa);
                }

                return None;
            },
            LookupIter::AnyRecords {
                records,
                query_name,
            } => loop {
                if let Some(record) = records.next() {
                    if record.name() != query_name {
                        continue;
                    }
                    return Some(record);
                }

                return None;
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupControlFlow<T, E = LookupError> {
    Continue(Result<T, E>),
    Break(Result<T, E>),
    Skip,
}

impl<T, E> fmt::Display for LookupControlFlow<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LookupControlFlow::Continue(Ok(_)) => write!(f, "LookupControlFlow::Continue(Ok)"),
            LookupControlFlow::Continue(Err(_)) => write!(f, "LookupControlFlow::Continue(Err)"),
            LookupControlFlow::Break(Ok(_)) => write!(f, "LookupControlFlow::Break(Ok)"),
            LookupControlFlow::Break(Err(_)) => write!(f, "LookupControlFlow::Break(Err)"),
            LookupControlFlow::Skip => write!(f, "LookupControlFlow::Skip"),
        }
    }
}

impl<T, E> LookupControlFlow<T, E> {
    pub fn is_continue(&self) -> bool {
        matches!(self, LookupControlFlow::Continue(_))
    }
    pub fn is_break(&self) -> bool {
        matches!(self, LookupControlFlow::Break(_))
    }
    pub fn is_skip(&self) -> bool {
        matches!(self, LookupControlFlow::Skip)
    }

    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> LookupControlFlow<U, E> {
        match self {
            LookupControlFlow::Continue(Ok(value)) => LookupControlFlow::Continue(Ok(f(value))),
            LookupControlFlow::Continue(Err(err)) => LookupControlFlow::Continue(Err(err)),
            LookupControlFlow::Break(Ok(value)) => LookupControlFlow::Break(Ok(f(value))),
            LookupControlFlow::Break(Err(err)) => LookupControlFlow::Break(Err(err)),
            LookupControlFlow::Skip => LookupControlFlow::Skip,
        }
    }

    pub fn map_err<F, O: FnOnce(E) -> F>(self, f: O) -> LookupControlFlow<T, F> {
        match self {
            LookupControlFlow::Continue(Ok(value)) => LookupControlFlow::Continue(Ok(value)),
            LookupControlFlow::Continue(Err(err)) => LookupControlFlow::Continue(Err(f(err))),
            LookupControlFlow::Break(Ok(value)) => LookupControlFlow::Break(Ok(value)),
            LookupControlFlow::Break(Err(err)) => LookupControlFlow::Break(Err(f(err))),
            LookupControlFlow::Skip => LookupControlFlow::Skip,
        }
    }

    pub fn unwrap(self) -> T
    where
        E: fmt::Debug,
    {
        match self {
            LookupControlFlow::Continue(Ok(value)) | LookupControlFlow::Break(Ok(value)) => value,
            LookupControlFlow::Continue(Err(err)) | LookupControlFlow::Break(Err(err)) => {
                panic!("{:?}", err)
            }
            LookupControlFlow::Skip => panic!("skip"),
        }
    }

    pub fn expect(self, msg: &str) -> T
    where
        E: fmt::Debug,
    {
        match self {
            LookupControlFlow::Continue(Ok(value)) | LookupControlFlow::Break(Ok(value)) => value,
            LookupControlFlow::Continue(Err(err)) | LookupControlFlow::Break(Err(err)) => {
                panic!("{msg}: {:?}", err)
            }
            LookupControlFlow::Skip => panic!("{msg}: skip"),
        }
    }

    pub fn unwrap_err(self) -> E {
        match self {
            LookupControlFlow::Continue(Ok(_)) | LookupControlFlow::Break(Ok(_)) => {
                panic!("ok")
            }
            LookupControlFlow::Continue(Err(err)) | LookupControlFlow::Break(Err(err)) => err,
            LookupControlFlow::Skip => panic!("skip"),
        }
    }

    pub fn unwrap_or_default(self) -> T
    where
        T: Default,
    {
        match self {
            LookupControlFlow::Continue(Ok(value)) | LookupControlFlow::Break(Ok(value)) => value,
            _ => T::default(),
        }
    }

    pub fn into_result(self) -> Option<Result<T, E>> {
        match self {
            LookupControlFlow::Continue(Ok(value)) | LookupControlFlow::Break(Ok(value)) => {
                Some(Ok(value))
            }
            LookupControlFlow::Continue(Err(err)) | LookupControlFlow::Break(Err(err)) => {
                Some(Err(err))
            }
            LookupControlFlow::Skip => None,
        }
    }
}
