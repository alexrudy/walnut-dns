//! Tests for lookup semantics: wildcards (RFC 4592), ANY handling (RFC 8482), and AXFR.

use std::str::FromStr;

use tower::ServiceExt;
use walnut_dns::authority::{AnyPolicy, Records as _};
use walnut_dns::server::{CatalogService, MessageMetadataLayer, ValidateLookupLayer};
use walnut_dns::{Catalog, SqliteStore};
use walnut_proto::op::{Message, Query, ResponseCode};
use walnut_proto::rr::rdata::{A, NS, SOA, TXT};
use walnut_proto::rr::{Name, RData, Record, RecordType, RrKey, SerialNumber, Zone, ZoneType};

mod support;
use support::subscribe;

fn name(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

fn add(zone: &mut Zone, owner: &str, rdata: RData) {
    zone.upsert(
        Record::from_rdata(name(owner), 300.into(), rdata),
        SerialNumber::ZERO,
    )
    .unwrap();
}

/// A zone with a wildcard, an ordinary host, and an empty non-terminal (`mid`).
fn zone() -> Zone {
    let origin = name("example.com.");
    let mut zone = Zone::empty(
        origin.clone(),
        Record::from_rdata(
            origin.clone(),
            3600.into(),
            SOA::new(
                name("ns.example.com."),
                name("hostmaster.example.com."),
                1,
                7200,
                3600,
                1209600,
                3600,
            ),
        ),
        ZoneType::Primary,
        true,
    );
    add(
        &mut zone,
        "example.com.",
        RData::NS(NS(name("ns.example.com."))),
    );
    add(&mut zone, "example.com.", RData::A(A::new(192, 0, 2, 1)));
    add(&mut zone, "*.example.com.", RData::A(A::new(192, 0, 2, 99)));
    add(
        &mut zone,
        "host.example.com.",
        RData::TXT(TXT::new(vec!["hello".into()])),
    );
    add(
        &mut zone,
        "leaf.mid.example.com.",
        RData::A(A::new(192, 0, 2, 7)),
    );
    zone
}

async fn query_with(zone: Zone, policy: AnyPolicy, q: &str, ty: RecordType) -> Message {
    subscribe();
    let catalog = Catalog::new(SqliteStore::new_in_memory().await.unwrap()).with_any_policy(policy);
    catalog.insert(zone).await.unwrap();

    let svc = tower::ServiceBuilder::new()
        .layer(MessageMetadataLayer::new())
        .layer(ValidateLookupLayer::new())
        .service(CatalogService::new(catalog));

    let mut message = Message::query();
    message.add_query(Query::query(name(q), ty));
    svc.oneshot(message).await.expect("response")
}

async fn query(q: &str, ty: RecordType) -> Message {
    query_with(zone(), AnyPolicy::Full, q, ty).await
}

fn answer_types(message: &Message) -> Vec<RecordType> {
    let mut types: Vec<_> = message.answers.iter().map(Record::record_type).collect();
    types.sort();
    types.dedup();
    types
}

// --- Wildcards (finding 9) ---

#[tokio::test]
async fn wildcard_synthesizes_for_missing_name() {
    let response = query("foo.example.com.", RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].name(), &name("foo.example.com."));
}

#[tokio::test]
async fn wildcard_matches_at_any_depth_below_encloser() {
    let response = query("a.b.foo.example.com.", RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].name(), &name("a.b.foo.example.com."));
}

#[tokio::test]
async fn wildcard_is_not_used_when_name_exists_with_other_type() {
    // host.example.com has TXT, so an A query is NODATA, not the wildcard's A.
    let response = query("host.example.com.", RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty(), "{:?}", response.answers);
}

#[tokio::test]
async fn wildcard_is_not_used_below_empty_non_terminal() {
    // `mid` exists (it has `leaf` below it), and there is no `*.mid`, so the closest
    // encloser is `mid` and `*.example.com` must not apply.
    let response = query("nope.mid.example.com.", RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    assert!(response.answers.is_empty());
}

#[tokio::test]
async fn wildcard_with_other_type_is_nodata() {
    // The wildcard matches the name, but only has A: TXT is NODATA, not NXDOMAIN.
    let response = query("foo.example.com.", RecordType::TXT).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());
}

// --- ANY (finding 11) ---

#[tokio::test]
async fn any_missing_name_is_nxdomain() {
    let response = query("nope.mid.example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
}

#[tokio::test]
async fn any_empty_non_terminal_is_nodata() {
    let response = query("mid.example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());
}

#[tokio::test]
async fn any_only_returns_records_at_the_name() {
    let response = query("example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let types = answer_types(&response);
    assert!(types.contains(&RecordType::SOA));
    assert!(types.contains(&RecordType::NS));
    assert!(types.contains(&RecordType::A));
    assert!(
        response
            .answers
            .iter()
            .all(|r| r.name() == &name("example.com."))
    );
}

#[tokio::test]
async fn any_uses_wildcard() {
    let response = query("foo.example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(answer_types(&response), vec![RecordType::A]);
    assert_eq!(response.answers[0].name(), &name("foo.example.com."));
}

#[tokio::test]
async fn any_policy_minimal_returns_one_rrset() {
    let response = query_with(zone(), AnyPolicy::Minimal, "example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(!response.answers.is_empty());
    assert_eq!(answer_types(&response).len(), 1, "{:?}", response.answers);
}

#[tokio::test]
async fn any_policy_hinfo_synthesizes_rfc8482() {
    let response = query_with(zone(), AnyPolicy::Hinfo, "example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
    match response.answers[0].data() {
        RData::HINFO(hinfo) => {
            assert_eq!(&*hinfo.cpu, b"RFC8482");
            assert!(hinfo.os.is_empty());
        }
        other => panic!("expected HINFO, got {other:?}"),
    }
}

#[tokio::test]
async fn any_policy_hinfo_still_reports_nxdomain() {
    let response = query_with(
        zone(),
        AnyPolicy::Hinfo,
        "nope.mid.example.com.",
        RecordType::ANY,
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
}

#[tokio::test]
async fn any_policy_notimp() {
    let response = query_with(zone(), AnyPolicy::NotImp, "example.com.", RecordType::ANY).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NotImp);
    assert!(response.answers.is_empty());
}

#[tokio::test]
async fn any_policy_does_not_affect_other_types() {
    let response = query_with(zone(), AnyPolicy::NotImp, "example.com.", RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert_eq!(response.answers.len(), 1);
}

#[test]
fn any_policy_parses() {
    for name in AnyPolicy::NAMES {
        let policy: AnyPolicy = name.parse().unwrap();
        assert_eq!(policy.to_string(), name);
    }
    assert!("bogus".parse::<AnyPolicy>().is_err());
}

// --- AXFR (finding 10) ---

#[tokio::test]
async fn axfr_without_soa_is_servfail_not_panic() {
    let mut zone = zone();
    zone.remove(&RrKey::new(name("example.com."), RecordType::SOA));
    let response = query_with(zone, AnyPolicy::Full, "example.com.", RecordType::AXFR).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn axfr_below_apex_is_notauth() {
    let response = query("host.example.com.", RecordType::AXFR).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NotAuth);
}

#[tokio::test]
async fn axfr_at_apex_returns_zone_bracketed_by_soa() {
    let response = query("example.com.", RecordType::AXFR).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let first = response.answers.first().unwrap();
    let last = response.answers.last().unwrap();
    assert_eq!(first.record_type(), RecordType::SOA);
    assert_eq!(last.record_type(), RecordType::SOA);
}
