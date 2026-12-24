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

use support::{Fixture, Keys, ORIGIN, Proof, TestServer, ZoneKeys, require};
use tokio::process::Command;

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
        self.assert_accepts_keys(zone, Keys::Combined).await
    }

    async fn assert_accepts_keys(self, zone: &walnut_proto::rr::Zone, keys: Keys) {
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
            // `-z`: one combined key signs everything, so ignore its KSK flag. With a
            // split, leave it off to have the roles checked.
            if let Keys::Combined = keys {
                command.arg("-z");
            }
            command.args(["-o", ORIGIN]);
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

// `ldns-verify-zone` is the stricter of the two: `dnssec-verify` accepts signed glue.
both_proofs!(dnssec_verify_accepts_the_fixture => |proof| async move {
    Checker::DnssecVerify.assert_accepts(&Fixture::new(proof).parent).await
});
both_proofs!(ldns_accepts_the_fixture => |proof| async move {
    Checker::Ldns.assert_accepts(&Fixture::new(proof).parent).await
});
both_proofs!(dnssec_verify_accepts_split_keys => |proof| async move {
    let zone = Fixture::with_keys(proof, Keys::Split).parent;
    Checker::DnssecVerify.assert_accepts_keys(&zone, Keys::Split).await
});
both_proofs!(ldns_accepts_split_keys => |proof| async move {
    let zone = Fixture::with_keys(proof, Keys::Split).parent;
    Checker::Ldns.assert_accepts_keys(&zone, Keys::Split).await
});

#[tokio::test]
async fn dnssec_verify_accepts_opt_out() {
    let zone = Fixture::new(Proof::Nsec3OptOut).parent;
    Checker::DnssecVerify.assert_accepts(&zone).await
}

#[tokio::test]
async fn ldns_accepts_opt_out() {
    let zone = Fixture::new(Proof::Nsec3OptOut).parent;
    Checker::Ldns.assert_accepts(&zone).await
}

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
    let other = ZoneKeys::generate(ORIGIN, Keys::Combined);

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

/// The DS names the key signing key, and the answer is signed by the other one.
#[tokio::test]
async fn resolver_validates_split_keys() {
    let Some(unbound_host) = require("unbound-host") else {
        return;
    };
    let fixture = Fixture::with_keys(Proof::Nsec, Keys::Split);
    let parent = TestServer::start(&[&fixture.parent]).await;
    let children = TestServer::start(&[&fixture.secure, &fixture.insecure]).await;

    let owner = "www.secure.example.com.";
    let output = support::resolve(&unbound_host, &parent, &children, &fixture.ds, owner).await;
    assert!(output.contains("192.0.2.30 (secure)"), "{output}");
}

/// The control: the resolver must notice a DS which does not match the zone.
#[tokio::test]
async fn resolver_rejects_the_wrong_trust_anchor() {
    let Some(unbound_host) = require("unbound-host") else {
        return;
    };
    let fixture = Fixture::new(Proof::Nsec);
    let parent = TestServer::start(&[&fixture.parent]).await;
    let children = TestServer::start(&[&fixture.secure, &fixture.insecure]).await;
    let other = ZoneKeys::generate(ORIGIN, Keys::Combined).ds(ORIGIN);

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
            Proof::Nsec3 | Proof::Nsec3OptOut => "NSEC3",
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
