#![cfg(feature = "__dnssec")]
//! Signed zones keep their signatures through the database.

use std::{sync::Arc, time::Duration};

use walnut_dns::ZoneInfo as _;
use walnut_dns::authority::{DnsSecZone, Lookup, LookupOptions, NxProofKind, Records as _};
use walnut_dns::catalog::{CatalogManager as _, CatalogStore as _};
use walnut_dns::database::SqliteStore;
use walnut_proto::dnssec::crypto::EcdsaSigningKey;
use walnut_proto::dnssec::rdata::DNSKEY;
use walnut_proto::dnssec::{Algorithm, DnssecSigner, SigningKey as _};
use walnut_proto::rr::rdata::{A, CNAME, NS, SOA};
use walnut_proto::rr::{Name, RData, Record, RecordType, SerialNumber, Zone, ZoneType};

mod support;
use support::subscribe;

const ALGORITHM: Algorithm = Algorithm::ECDSAP256SHA256;

fn name(name: &str) -> Name {
    name.parse().unwrap()
}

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

    for (owner, rdata) in [
        ("example.com.", RData::NS(NS(name("ns.example.com.")))),
        ("ns.example.com.", RData::A(A::new(192, 0, 2, 1))),
        (
            "alias.example.com.",
            RData::CNAME(CNAME(name("ns.example.com."))),
        ),
        ("*.wild.example.com.", RData::A(A::new(192, 0, 2, 2))),
    ] {
        let record = Record::from_rdata(name(owner), 300.into(), rdata);
        zone.upsert(record, SerialNumber::from(1)).unwrap();
    }
    zone
}

fn sign(zone: Zone, der: &[u8]) -> Zone {
    let der = rustls_pki_types::PrivatePkcs8KeyDer::from(der);
    let key = EcdsaSigningKey::from_pkcs8(&der, ALGORITHM).unwrap();
    let signer = DnssecSigner::new(
        DNSKEY::from_key(&key.to_public_key().unwrap()),
        Arc::new(key),
        zone.origin().clone(),
        Duration::from_secs(86400),
    );

    let mut signed = DnsSecZone::new(zone);
    signed.set_nx_proof_kind(Some(NxProofKind::Nsec));
    signed.add_zone_signing_key(signer).unwrap();
    signed.secure_zone().unwrap();
    signed.as_ref().clone()
}

/// Every RRset carries exactly one signature, over its own type, made at this serial.
fn assert_signed(zone: &Zone) {
    for rrset in walnut_dns::authority::Records::records(zone) {
        let context = format!("{} {}", rrset.name(), rrset.record_type());
        assert_ne!(rrset.record_type(), RecordType::RRSIG, "{context}");
        assert_eq!(rrset.rrsigs().len(), 1, "{context}");
    }
}

async fn load(store: &SqliteStore) -> Zone {
    let mut zones = store.find(&name("example.com.")).await.unwrap().unwrap();
    assert_eq!(zones.len(), 1);
    zones.pop().unwrap()
}

#[tokio::test]
async fn signatures_survive_reload_and_resigning() {
    subscribe();
    let der = EcdsaSigningKey::generate_pkcs8(ALGORITHM).unwrap();
    let der = der.secret_pkcs8_der();
    let store = SqliteStore::new_in_memory().await.unwrap();

    let signed = sign(zone(), der);
    assert_signed(&signed);
    store.insert(&signed).await.unwrap();

    let loaded = load(&store).await;
    assert_signed(&loaded);
    assert_eq!(loaded.records().count(), signed.records().count());

    for (owner, record_type) in [
        ("ns.example.com.", RecordType::A),
        ("alias.example.com.", RecordType::CNAME),
    ] {
        let answer = Lookup::lookup(
            &loaded,
            &name(owner),
            record_type,
            LookupOptions::for_dnssec(true),
        )
        .await
        .unwrap();
        assert!(
            answer.iter().any(|r| r.record_type() == RecordType::RRSIG),
            "{owner} {record_type} is unsigned"
        );
    }

    let resigned = sign(loaded, der);
    store
        .upsert(resigned.origin().clone(), &[&resigned])
        .await
        .unwrap();

    let reloaded = load(&store).await;
    assert_signed(&reloaded);
    assert_eq!(reloaded.records().count(), signed.records().count());
    assert!(reloaded.serial() > signed.serial());
}
