//! Tests for lookup semantics: wildcards (RFC 4592), ANY handling (RFC 8482), and AXFR.

use std::str::FromStr;

use tower::ServiceExt;
use walnut_dns::authority::{AnyPolicy, Records as _};
use walnut_dns::server::{CatalogService, MessageMetadataLayer, ValidateLookupLayer};
use walnut_dns::{Catalog, SqliteStore};
use walnut_proto::op::{Message, Query, ResponseCode};
use walnut_proto::rr::rdata::{A, AAAA, NS, SOA, TXT};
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

    // A delegation: one in-bailiwick nameserver (needs glue), one out-of-bailiwick.
    let sub = "sub.example.com.";
    add(&mut zone, sub, RData::NS(NS(name("ns1.sub.example.com."))));
    add(&mut zone, sub, RData::NS(NS(name("ns.elsewhere.net."))));
    add(
        &mut zone,
        "ns1.sub.example.com.",
        RData::A(A::new(192, 0, 2, 53)),
    );
    add(
        &mut zone,
        "ns1.sub.example.com.",
        RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 53)),
    );
    // Data below the cut which the parent holds, but must not answer from.
    add(
        &mut zone,
        "occluded.sub.example.com.",
        RData::A(A::new(192, 0, 2, 66)),
    );
    // A nested cut below the first one: the outer cut still wins.
    add(
        &mut zone,
        "deep.sub.example.com.",
        RData::NS(NS(name("ns.deep.example.org."))),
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

// --- Delegation (finding 2) ---

fn authority_ns_targets(message: &Message) -> Vec<Name> {
    let mut targets: Vec<Name> = message
        .authorities
        .iter()
        .filter_map(|r| r.data().as_ns().map(|ns| ns.0.clone()))
        .collect();
    targets.sort();
    targets
}

/// Assert a response is a well-formed referral to `sub.example.com.`
fn assert_referral_to_sub(response: &Message) {
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(
        !response.metadata.authoritative,
        "referrals are not authoritative"
    );
    assert!(response.answers.is_empty(), "{:?}", response.answers);
    let mut expected = vec![name("ns.elsewhere.net."), name("ns1.sub.example.com.")];
    expected.sort();
    assert_eq!(authority_ns_targets(response), expected);
    assert!(
        response
            .authorities
            .iter()
            .all(|r| r.name() == &name("sub.example.com.")),
        "NS must be owned by the cut"
    );
    assert!(
        response
            .authorities
            .iter()
            .all(|r| r.record_type() != RecordType::SOA),
        "a referral carries no SOA"
    );
}

#[tokio::test]
async fn referral_for_name_below_cut() {
    let response = query("www.sub.example.com.", RecordType::A).await;
    assert_referral_to_sub(&response);
}

#[tokio::test]
async fn referral_includes_glue_only_for_in_bailiwick_servers() {
    let response = query("www.sub.example.com.", RecordType::A).await;

    let mut glue_types: Vec<_> = response
        .additionals
        .iter()
        .map(Record::record_type)
        .collect();
    glue_types.sort();
    assert_eq!(glue_types, vec![RecordType::A, RecordType::AAAA]);
    assert!(
        response
            .additionals
            .iter()
            .all(|r| r.name() == &name("ns1.sub.example.com.")),
        "no glue for ns.elsewhere.net: {:?}",
        response.additionals
    );
}

#[tokio::test]
async fn referral_at_the_cut_itself() {
    for ty in [
        RecordType::A,
        RecordType::NS,
        RecordType::TXT,
        RecordType::ANY,
    ] {
        let response = query("sub.example.com.", ty).await;
        assert_referral_to_sub(&response);
    }
}

#[tokio::test]
async fn referral_takes_precedence_over_occluded_data() {
    // The parent holds an A record below the cut, but must not answer from it.
    let response = query("occluded.sub.example.com.", RecordType::A).await;
    assert_referral_to_sub(&response);
}

#[tokio::test]
async fn referral_takes_precedence_over_wildcards() {
    // `*.example.com` would match, but the name is below a delegation.
    let response = query("anything.sub.example.com.", RecordType::A).await;
    assert_referral_to_sub(&response);
}

#[tokio::test]
async fn nested_cut_refers_to_outermost_delegation() {
    let response = query("host.deep.sub.example.com.", RecordType::A).await;
    assert_referral_to_sub(&response);
}

#[tokio::test]
async fn ds_at_cut_is_answered_by_parent() {
    // DS lives in the parent: this is an authoritative NODATA, not a referral.
    let response = query("sub.example.com.", RecordType::DS).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert!(response.answers.is_empty());
    assert!(
        response
            .authorities
            .iter()
            .any(|r| r.record_type() == RecordType::SOA),
        "NODATA carries the SOA"
    );
}

#[tokio::test]
async fn ds_below_cut_is_still_a_referral() {
    let response = query("www.sub.example.com.", RecordType::DS).await;
    assert_referral_to_sub(&response);
}

#[tokio::test]
async fn apex_ns_is_not_a_delegation() {
    let response = query("example.com.", RecordType::NS).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(answer_types(&response), vec![RecordType::NS]);
}

#[tokio::test]
async fn names_outside_the_cut_are_unaffected() {
    // Siblings of the cut, including one sharing a label prefix.
    let response = query("host.example.com.", RecordType::TXT).await;
    assert!(response.metadata.authoritative);
    assert_eq!(answer_types(&response), vec![RecordType::TXT]);

    let response = query("notsub.example.com.", RecordType::A).await;
    assert!(
        response.metadata.authoritative,
        "wildcard answer is authoritative"
    );
    assert_eq!(answer_types(&response), vec![RecordType::A]);
}

#[tokio::test]
async fn axfr_includes_delegation_records() {
    let response = query("example.com.", RecordType::AXFR).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert!(
        response
            .answers
            .iter()
            .any(|r| r.name() == &name("sub.example.com.") && r.record_type() == RecordType::NS)
    );
}
