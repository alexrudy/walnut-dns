//! Signed zones, checked by independent DNSSEC implementations.
//!
//! Each test signs a zone, stores it in SQLite, serves it, and asks another
//! implementation what it thinks: BIND (`dnssec-verify`, `delv`, `dig`), ldns
//! (`ldns-verify-zone`) and Unbound (`unbound-host`). A test whose tool is missing is
//! skipped, except in CI, where it fails.
//!
//! Tests marked `ignore` are known failures, labelled with the phase of
//! `docs/dnssec-plan.md` which fixes them. `cargo test -- --ignored` runs them.
#![cfg(feature = "__dnssec")]

mod support;

use std::path::PathBuf;

use support::{Fixture, ORIGIN, Proof, TestServer, ZoneKey, require};
use tokio::process::Command;
use walnut_proto::dnssec::rdata::DS;
use walnut_proto::dnssec::{Algorithm, DigestType, SigningKey as _};

/// Run one check against both kinds of denial of existence.
macro_rules! both_proofs {
    ($(#[$attr:meta])* $test:ident => $check:expr) => {
        mod $test {
            #[allow(unused_imports)]
            use super::*;

            #[tokio::test]
            $(#[$attr])*
            async fn nsec() {
                ($check)(Proof::Nsec).await
            }

            #[tokio::test]
            $(#[$attr])*
            async fn nsec3() {
                ($check)(Proof::Nsec3).await
            }
        }
    };
}

// Zone checks: is the zone, as transferred, correctly signed?

#[derive(Clone, Copy)]
enum Checker {
    DnssecVerify,
    Ldns,
}

impl Checker {
    async fn assert_accepts(self, zone: &walnut_proto::rr::Zone) {
        let tool = match self {
            Checker::DnssecVerify => "dnssec-verify",
            Checker::Ldns => "ldns-verify-zone",
        };
        let (Some(checker), Some(dig)) = (require(tool), require("dig")) else {
            return;
        };

        let server = TestServer::start(&[zone]).await;
        let (_dir, path) = support::transfer(&dig, &server).await;

        let mut command = Command::new(checker);
        if let Checker::DnssecVerify = self {
            // `-z`: one combined key signs everything, so ignore its KSK flag.
            command.args(["-z", "-o", ORIGIN]);
        }
        let ran = support::run(command.arg(&path)).await;
        assert!(ran.success, "{tool} rejected the zone:\n{}", ran.output);
    }
}

// The control: these show that the zone checkers can accept a zone from us at all.
both_proofs!(dnssec_verify_accepts_a_flat_zone => |proof| async move {
    Checker::DnssecVerify.assert_accepts(&support::flat_zone(proof)).await
});
both_proofs!(ldns_accepts_a_flat_zone => |proof| async move {
    Checker::Ldns.assert_accepts(&support::flat_zone(proof)).await
});

// `dnssec-verify` objects to the NSEC records on glue, but not to signatures on glue, so
// with NSEC3 it accepts the fixture. `ldns-verify-zone` is the stricter of the two.
mod dnssec_verify_accepts_the_fixture {
    use super::*;

    #[tokio::test]
    #[ignore = "Phase 2: glue has NSEC records"]
    async fn nsec() {
        let zone = Fixture::new(Proof::Nsec).parent;
        Checker::DnssecVerify.assert_accepts(&zone).await
    }

    #[tokio::test]
    async fn nsec3() {
        let zone = Fixture::new(Proof::Nsec3).parent;
        Checker::DnssecVerify.assert_accepts(&zone).await
    }
}
both_proofs!(
    #[ignore = "Phase 2: delegation NS records and glue are signed"]
    ldns_accepts_the_fixture => |proof| async move {
        Checker::Ldns.assert_accepts(&Fixture::new(proof).parent).await
    }
);

// Answer checks: does `delv` validate what the server says?

const POSITIVE: &str = "; fully validated";
const NEGATIVE: &str = "; negative response, fully validated";

/// Ask `delv` about a name in the fixture, and require these lines in its report.
async fn assert_delv(proof: Proof, owner: &str, record_type: &str, expected: &[&str]) {
    let Some(delv) = require("delv") else {
        return;
    };
    let fixture = Fixture::new(proof);
    let server = TestServer::start(&[&fixture.parent]).await;

    let Some(output) = support::delv(&delv, &server, &fixture.dnskey, owner, record_type).await
    else {
        return;
    };
    for line in expected {
        assert!(
            output.contains(line),
            "{owner} {record_type}: expected {line:?} in:\n{output}"
        );
    }
    assert!(
        !output.contains("; unsigned answer"),
        "{owner} {record_type} is unsigned:\n{output}"
    );
}

both_proofs!(delv_validates_an_answer => |proof| {
    assert_delv(proof, "www.example.com.", "A", &[POSITIVE])
});
both_proofs!(delv_validates_a_cname => |proof| {
    assert_delv(proof, "alias.example.com.", "A", &[POSITIVE])
});

both_proofs!(
    #[ignore = "Phase 3: no denial of existence on the wire"]
    delv_validates_nxdomain => |proof| {
        assert_delv(proof, "missing.example.com.", "A", &["ncache nxdomain", NEGATIVE])
    }
);
both_proofs!(
    #[ignore = "Phase 3: no denial of existence on the wire"]
    delv_validates_nodata => |proof| {
        assert_delv(proof, "www.example.com.", "TXT", &["ncache nxrrset", NEGATIVE])
    }
);
both_proofs!(
    #[ignore = "Phase 3: no denial of existence on the wire"]
    delv_validates_nodata_at_an_empty_non_terminal => |proof| {
        assert_delv(proof, "ent.example.com.", "A", &["ncache nxrrset", NEGATIVE])
    }
);
both_proofs!(
    #[ignore = "Phase 3: wildcard answers are unsigned"]
    delv_validates_a_wildcard_answer => |proof| {
        assert_delv(proof, "any.wild.example.com.", "A", &[POSITIVE])
    }
);
both_proofs!(
    #[ignore = "Phase 3: no denial of existence on the wire"]
    delv_validates_wildcard_nodata => |proof| {
        assert_delv(proof, "any.wild.example.com.", "TXT", &["ncache nxrrset", NEGATIVE])
    }
);

/// The control: `delv` must notice a trust anchor which did not sign the zone.
#[tokio::test]
async fn delv_rejects_the_wrong_trust_anchor() {
    let Some(delv) = require("delv") else {
        return;
    };
    let fixture = Fixture::new(Proof::Nsec);
    let server = TestServer::start(&[&fixture.parent]).await;
    let other = ZoneKey::generate(ORIGIN);

    let Some(output) = support::delv(&delv, &server, &other.dnskey, "www.example.com.", "A").await
    else {
        return;
    };
    assert!(output.contains("resolution failed"), "{output}");
    assert!(!output.contains(POSITIVE), "{output}");
}

// Resolver checks: does a validating resolver follow the chain of trust?

/// Resolve a name through `unbound-host`, and require this security status.
async fn assert_resolves(proof: Proof, owner: &str, address: &str, status: &str) {
    let Some(unbound_host) = require("unbound-host") else {
        return;
    };
    let fixture = Fixture::new(proof);
    let parent = TestServer::start(&[&fixture.parent]).await;
    let children = TestServer::start(&[&fixture.secure, &fixture.insecure]).await;

    let output = support::resolve(&unbound_host, &parent, &children, &fixture.ds, owner).await;
    let expected = format!("{owner} has address {address} ({status})");
    assert!(
        output.contains(&expected),
        "expected {expected:?} in:\n{output}"
    );
}

both_proofs!(resolver_validates_an_answer => |proof| {
    assert_resolves(proof, "www.example.com.", "192.0.2.10", "secure")
});
both_proofs!(resolver_validates_a_secure_delegation => |proof| {
    assert_resolves(proof, "www.secure.example.com.", "192.0.2.30", "secure")
});
both_proofs!(
    #[ignore = "Phase 3: no proof that an insecure delegation has no DS"]
    resolver_accepts_an_insecure_delegation => |proof| {
        assert_resolves(proof, "www.insecure.example.com.", "192.0.2.40", "insecure")
    }
);

/// The control: the resolver must notice a DS which does not match the zone.
#[tokio::test]
async fn resolver_rejects_the_wrong_trust_anchor() {
    let Some(unbound_host) = require("unbound-host") else {
        return;
    };
    let fixture = Fixture::new(Proof::Nsec);
    let parent = TestServer::start(&[&fixture.parent]).await;
    let children = TestServer::start(&[&fixture.secure, &fixture.insecure]).await;
    let other = ZoneKey::generate(ORIGIN).ds(ORIGIN);

    let owner = "www.example.com.";
    let output = support::resolve(&unbound_host, &parent, &children, &other, owner).await;
    assert!(output.contains("BOGUS"), "{output}");
}

// Checks on the shape of responses, which no validator exercises here: a resolver cannot
// follow a referral to a server which is not on port 53.

/// The record types in the authority section of a referral for `owner`.
async fn referral_types(dig: &PathBuf, proof: Proof, owner: &str) -> Vec<String> {
    let fixture = Fixture::new(proof);
    let server = TestServer::start(&[&fixture.parent]).await;
    let output = support::dig(dig, &server, &[owner, "A", "+norecurse", "+dnssec"]).await;

    output
        .lines()
        .skip_while(|line| !line.starts_with(";; AUTHORITY SECTION"))
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_whitespace().nth(3))
        .map(str::to_owned)
        .collect()
}

both_proofs!(
    #[ignore = "Phase 3: referrals carry no DS"]
    secure_referral_carries_the_ds => |proof| async move {
        let Some(dig) = require("dig") else { return };
        let types = referral_types(&dig, proof, "www.secure.example.com.").await;
        for expected in ["NS", "DS", "RRSIG"] {
            assert!(types.iter().any(|t| t == expected), "no {expected} in {types:?}");
        }
    }
);
both_proofs!(
    #[ignore = "Phase 3: referrals carry no proof that there is no DS"]
    insecure_referral_proves_there_is_no_ds => |proof| async move {
        let Some(dig) = require("dig") else { return };
        let types = referral_types(&dig, proof, "www.insecure.example.com.").await;
        let denial = match proof {
            Proof::Nsec => "NSEC",
            Proof::Nsec3 => "NSEC3",
        };
        for expected in ["NS", denial, "RRSIG"] {
            assert!(types.iter().any(|t| t == expected), "no {expected} in {types:?}");
        }
    }
);

#[tokio::test]
#[ignore = "Phase 3: a DS query at a hosted child apex is answered by the child"]
async fn ds_is_answered_by_the_parent_when_both_are_hosted() {
    let Some(dig) = require("dig") else {
        return;
    };
    let fixture = Fixture::new(Proof::Nsec);
    let server = TestServer::start(&[&fixture.parent, &fixture.secure]).await;

    let output = support::dig(&dig, &server, &["secure.example.com.", "DS", "+short"]).await;
    assert!(!output.trim().is_empty(), "no DS from the parent");
}

#[tokio::test]
#[ignore = "Phase 3: AXFR omits signatures unless DO is set"]
async fn transfer_includes_signatures_without_do() {
    let Some(dig) = require("dig") else {
        return;
    };
    let fixture = Fixture::new(Proof::Nsec);
    let server = TestServer::start(&[&fixture.parent]).await;

    let output = support::dig(&dig, &server, &[ORIGIN, "AXFR"]).await;
    let signed = output
        .lines()
        .any(|line| line.split_whitespace().nth(3) == Some("RRSIG"));
    assert!(signed, "no RRSIG records:\n{output}");
}

#[test]
#[ignore = "Phase 2: DS::from_key computes the key tag over the public key alone"]
fn ds_from_key_has_the_key_tag_of_its_dnskey() {
    let algorithm = Algorithm::ECDSAP256SHA256;
    let der = walnut_proto::dnssec::crypto::EcdsaSigningKey::generate_pkcs8(algorithm).unwrap();
    let key = walnut_proto::dnssec::crypto::EcdsaSigningKey::from_pkcs8(&der, algorithm).unwrap();
    let public_key = key.to_public_key().unwrap();

    let ds = DS::from_key(&public_key, &support::name(ORIGIN), DigestType::SHA256).unwrap();
    let dnskey = walnut_proto::dnssec::rdata::DNSKEY::from_key(&public_key);
    assert_eq!(ds.key_tag(), dnskey.calculate_key_tag().unwrap());
}
