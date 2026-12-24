#![cfg(feature = "__dnssec")]
//! What signing a zone adds to it, and what it leaves alone.

use std::collections::BTreeSet;
use std::time::Duration;

use jiff::Timestamp;
use walnut_dns::ZoneInfo as _;
use walnut_dns::authority::{DnsSecZone, NxProofKind, Records as _};
use walnut_dns::database::{DnsKey, KeyRole};
use walnut_proto::dnssec::rdata::{DNSSECRData, DS};
use walnut_proto::dnssec::{Algorithm, DigestType, DnssecSigner, Nsec3HashAlgorithm};
use walnut_proto::rr::rdata::{A, NS, SOA};
use walnut_proto::rr::{Name, RData, Record, RecordSet, RecordType, RrKey, SerialNumber, Zone};
use walnut_proto::rr::{TimeToLive, ZoneType};

mod support;
use support::subscribe;

const DAY: Duration = Duration::from_secs(86400);

fn name(name: &str) -> Name {
    name.parse().unwrap()
}

/// A zone whose SOA TTL (3600) is above its MINIMUM (300), with a secure delegation, an
/// insecure one, and glue.
fn zone() -> Zone {
    let origin = name("example.com.");
    let soa = SOA::new(
        name("ns.example.com."),
        name("admin.example.com."),
        1,
        3600,
        600,
        86400,
        300,
    );
    let mut zone = Zone::empty(
        origin.clone(),
        Record::from_rdata(origin, 3600.into(), soa),
        ZoneType::Primary,
        true,
    );
    let ds = DS::new(
        1,
        Algorithm::ECDSAP256SHA256,
        DigestType::SHA256,
        vec![0; 32],
    );
    let address = |last| RData::A(A::new(192, 0, 2, last));

    for (owner, rdata) in [
        ("example.com.", RData::NS(NS(name("ns.example.com.")))),
        ("ns.example.com.", address(1)),
        ("host.ent.example.com.", address(2)),
        (
            "secure.example.com.",
            RData::NS(NS(name("ns.secure.example.com."))),
        ),
        ("secure.example.com.", RData::DNSSEC(DNSSECRData::DS(ds))),
        ("secure.example.com.", address(3)),
        ("ns.secure.example.com.", address(3)),
        (
            "insecure.example.com.",
            RData::NS(NS(name("ns.insecure.example.com."))),
        ),
        ("ns.insecure.example.com.", address(4)),
    ] {
        let record = Record::from_rdata(name(owner), 600.into(), rdata);
        zone.upsert(record, SerialNumber::from(1)).unwrap();
    }
    zone
}

fn signer(role: KeyRole) -> DnssecSigner {
    DnsKey::generate(role)
        .unwrap()
        .with_sig_validity(DAY)
        .signer(name("example.com."))
        .unwrap()
}

fn signed(kind: NxProofKind, signers: Vec<DnssecSigner>) -> DnsSecZone<Zone> {
    let mut authority = DnsSecZone::new(zone());
    authority.set_nx_proof_kind(Some(kind));
    for signer in signers {
        authority.add_zone_signing_key(signer).unwrap();
    }
    authority.secure_zone().unwrap();
    authority
}

fn rrset<'z>(zone: &'z Zone, owner: &str, record_type: RecordType) -> Option<&'z RecordSet> {
    zone.get(&RrKey::new(name(owner), record_type))
}

/// The RRsets of a zone. `Zone::records` yields single records instead.
fn rrsets(zone: &Zone) -> impl Iterator<Item = &RecordSet> {
    walnut_dns::authority::Records::records(zone)
}

/// The key tags which signed an RRset.
fn signed_by(rrset: &RecordSet) -> BTreeSet<u16> {
    rrset
        .rrsigs()
        .iter()
        .map(|record| match record.rdata() {
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => rrsig.input().key_tag,
            other => panic!("not an RRSIG: {other:?}"),
        })
        .collect()
}

fn tags(signers: &[&DnssecSigner]) -> BTreeSet<u16> {
    signers
        .iter()
        .map(|signer| signer.calculate_key_tag().unwrap())
        .collect()
}

/// The owner names of the NSEC records, each with the next name and the types listed.
fn chain(zone: &Zone) -> Vec<(String, String, BTreeSet<RecordType>)> {
    rrsets(zone)
        .filter(|rrset| rrset.record_type() == RecordType::NSEC)
        .flat_map(|rrset| rrset.records(false))
        .map(|record| match record.rdata() {
            RData::DNSSEC(DNSSECRData::NSEC(nsec)) => (
                record.name().to_string(),
                nsec.next_domain_name().to_string(),
                nsec.type_bit_maps().collect(),
            ),
            other => panic!("not an NSEC: {other:?}"),
        })
        .collect()
}

#[test]
fn only_authoritative_data_is_signed() {
    subscribe();
    let key = signer(KeyRole::Combined);
    let authority = signed(NxProofKind::Nsec, vec![key.clone()]);
    let zone = authority.as_ref();

    for rrset in rrsets(zone) {
        let owner = rrset.name().to_string();
        let record_type = rrset.record_type();
        let glue = owner.starts_with("ns.secure.") || owner.starts_with("ns.insecure.");
        let delegated = owner == "secure.example.com." || owner == "insecure.example.com.";
        let belongs_to_child =
            glue || (delegated && matches!(record_type, RecordType::NS | RecordType::A));

        let expected = if belongs_to_child {
            tags(&[])
        } else {
            tags(&[&key])
        };
        assert_eq!(signed_by(rrset), expected, "{owner} {record_type}");
    }
}

#[test]
fn nsec_chain_stops_at_delegations() {
    subscribe();
    let authority = signed(NxProofKind::Nsec, vec![signer(KeyRole::Combined)]);

    use RecordType::{A, DNSKEY, DS, NS, NSEC, RRSIG, SOA};
    let entry = |owner: &str, next: &str, types: &[RecordType]| {
        let types = types.iter().copied().chain([NSEC, RRSIG]).collect();
        (owner.to_owned(), next.to_owned(), types)
    };
    assert_eq!(
        chain(authority.as_ref()),
        vec![
            entry("example.com.", "host.ent.example.com.", &[NS, SOA, DNSKEY]),
            entry("host.ent.example.com.", "insecure.example.com.", &[A]),
            entry("insecure.example.com.", "ns.example.com.", &[NS]),
            entry("ns.example.com.", "secure.example.com.", &[A]),
            entry("secure.example.com.", "example.com.", &[NS, DS]),
        ]
    );
}

#[test]
fn denial_records_use_the_lower_of_soa_ttl_and_minimum() {
    subscribe();
    for (kind, record_type) in [
        (NxProofKind::Nsec, RecordType::NSEC),
        (NxProofKind::nsec3(), RecordType::NSEC3),
    ] {
        let authority = signed(kind, vec![signer(KeyRole::Combined)]);
        let ttls: BTreeSet<_> = rrsets(&authority)
            .filter(|rrset| rrset.record_type() == record_type)
            .map(RecordSet::ttl)
            .collect();
        assert_eq!(ttls, BTreeSet::from([TimeToLive::from(300)]));
    }
}

#[test]
fn split_keys_divide_the_signing() {
    subscribe();
    let ksk = signer(KeyRole::KeySigning);
    let zsk = signer(KeyRole::ZoneSigning);
    assert_eq!(ksk.dnskey().flags(), 257);
    assert_eq!(zsk.dnskey().flags(), 256);
    let authority = signed(NxProofKind::Nsec, vec![ksk.clone(), zsk.clone()]);
    let zone = authority.as_ref();

    let dnskey = rrset(zone, "example.com.", RecordType::DNSKEY).unwrap();
    assert_eq!(dnskey.records(false).count(), 2);
    assert_eq!(signed_by(dnskey), tags(&[&ksk]));

    for record_type in [RecordType::SOA, RecordType::NS, RecordType::NSEC] {
        let rrset = rrset(zone, "example.com.", record_type).unwrap();
        assert_eq!(signed_by(rrset), tags(&[&zsk]), "{record_type}");
    }
}

#[test]
fn signatures_are_backdated_and_last_for_the_validity_period() {
    subscribe();
    let before = Timestamp::now().as_second();
    let authority = signed(NxProofKind::Nsec, vec![signer(KeyRole::Combined)]);
    let after = Timestamp::now().as_second();

    let soa = rrset(authority.as_ref(), "example.com.", RecordType::SOA).unwrap();
    let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = soa.rrsigs()[0].rdata() else {
        panic!("no RRSIG");
    };
    let inception = i64::from(rrsig.input().sig_inception.get());
    let expiration = i64::from(rrsig.input().sig_expiration.get());

    assert!((before - 3600..=after - 3600).contains(&inception));
    let day = DAY.as_secs() as i64;
    assert!((before + day..=after + day).contains(&expiration));
}

#[test]
fn each_run_bumps_the_serial_once_and_replaces_the_signatures() {
    subscribe();
    let mut authority = signed(NxProofKind::Nsec, vec![signer(KeyRole::Combined)]);
    let serial = authority.serial();
    let records = rrsets(&authority).count();

    authority.secure_zone().unwrap();

    assert_eq!(authority.serial(), serial + 1);
    assert_eq!(rrsets(&authority).count(), records);
    assert!(rrsets(&authority).all(|rrset| rrset.rrsigs().len() <= 1));
}

#[test]
fn changing_the_proof_kind_removes_the_old_chain() {
    subscribe();
    let mut authority = signed(NxProofKind::Nsec, vec![signer(KeyRole::Combined)]);
    let count = |authority: &DnsSecZone<Zone>, record_type| {
        rrsets(authority)
            .filter(|rrset| rrset.record_type() == record_type)
            .count()
    };

    authority.set_nx_proof_kind(Some(NxProofKind::nsec3()));
    authority.secure_zone().unwrap();
    assert_eq!(count(&authority, RecordType::NSEC), 0);
    // Five names in the NSEC chain, and the empty non-terminal `ent`.
    assert_eq!(count(&authority, RecordType::NSEC3), 6);
    assert_eq!(count(&authority, RecordType::NSEC3PARAM), 1);

    authority.set_nx_proof_kind(Some(NxProofKind::Nsec));
    authority.secure_zone().unwrap();
    assert_eq!(count(&authority, RecordType::NSEC3), 0);
    assert_eq!(count(&authority, RecordType::NSEC3PARAM), 0);
    assert_eq!(count(&authority, RecordType::NSEC), 5);
}

#[test]
fn opt_out_leaves_insecure_delegations_out() {
    subscribe();
    let opt_out = NxProofKind::Nsec3 {
        algorithm: Nsec3HashAlgorithm::SHA1,
        salt: [].into(),
        iterations: 0,
        opt_out: true,
    };
    let authority = signed(opt_out, vec![signer(KeyRole::Combined)]);

    let chain = rrsets(&authority)
        .filter(|rrset| rrset.record_type() == RecordType::NSEC3)
        .count();
    assert_eq!(chain, 5);

    let param = rrset(authority.as_ref(), "example.com.", RecordType::NSEC3PARAM).unwrap();
    let RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)) =
        param.records(false).next().unwrap().rdata()
    else {
        panic!("no NSEC3PARAM");
    };
    assert!(!param.opt_out(), "NSEC3PARAM flags must be zero");
}

#[test]
fn keys_which_are_gone_leave_the_dnskey_rrset() {
    subscribe();
    let old = signed(NxProofKind::Nsec, vec![signer(KeyRole::Combined)]);
    let new_key = signer(KeyRole::Combined);

    let mut authority = DnsSecZone::new(old.as_ref().clone());
    authority.add_zone_signing_key(new_key.clone()).unwrap();
    authority.secure_zone().unwrap();

    let dnskey = rrset(authority.as_ref(), "example.com.", RecordType::DNSKEY).unwrap();
    assert_eq!(dnskey.records(false).count(), 1);
    assert_eq!(signed_by(dnskey), tags(&[&new_key]));
}

#[test]
fn disabling_dnssec_removes_everything_signing_added() {
    subscribe();
    let original = zone();
    let mut authority = signed(NxProofKind::nsec3(), vec![signer(KeyRole::Combined)]);

    authority.set_dnssec_enabled(false);
    authority.secure_zone().unwrap();

    let keys = |zone: &Zone| zone.keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(authority.as_ref()), keys(&original));
    assert!(rrsets(&authority).all(|rrset| rrset.rrsigs().is_empty()));
}

#[test]
fn a_signed_zone_is_not_stripped_for_want_of_keys() {
    subscribe();
    let signed = signed(NxProofKind::Nsec, vec![signer(KeyRole::Combined)]);
    let mut authority = DnsSecZone::new(signed.as_ref().clone());

    assert!(authority.secure_zone().is_err());
    assert_eq!(authority.serial(), signed.serial());
    assert_eq!(rrsets(&authority).count(), rrsets(&signed).count());
}
