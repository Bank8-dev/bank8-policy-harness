// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8 Group
// SPDX-License-Identifier: Apache-2.0

//! Shared Sentin8:Policy test harness (TST-11).
//!
//! Every service carried its own copy of the same ten policy tests - the same
//! engine construction, the same `RequestCtx` builder, the same assertions -
//! differing only in the service name and the list of actions its handlers
//! declare. Eight copies of identical logic means eight places to fix a bug and
//! eight places for the copies to drift apart.
//!
//! This crate holds the logic once. A service's `tests/policy.rs` becomes a
//! short declaration:
//!
//! ```ignore
//! bank8_policy_harness::assert_policy_contract(
//!     "bank8:accounting",
//!     bank8_accounting_server::registration::SCOPE_MIRROR_POLICIES,
//!     &["bank8:accounting:gl:read", "bank8:accounting:gl:write"],
//! );
//! ```
//!
//! The action list stays in the service, because that list *is* service-specific
//! - it is the claim "these are the actions my handlers declare", and a shared
//! list would defeat the purpose of the coverage check.

use uuid::Uuid;

use sentin8::shield::{
    EvalTarget, PolicyEngine, PolicyMode, PolicyOrigin, PolicySetRecord, RequestCtx,
};

/// The nil environment used by the pure policy tests.
pub const ENV: Uuid = Uuid::nil();

/// Build a `PolicySetRecord` for the mirror set.
pub fn row(
    service: &str,
    name: &str,
    policies: &str,
    mode: PolicyMode,
    origin: PolicyOrigin,
) -> PolicySetRecord {
    PolicySetRecord {
        id: Uuid::new_v4(),
        env_id: ENV,
        service: service.into(),
        policy_set_name: name.into(),
        description: String::new(),
        policies: policies.into(),
        schema: None,
        origin,
        mode,
        version: 1,
        enabled: true,
    }
}

/// Build a `RequestCtx` for a token type and scope list.
pub fn ctx(token_type: &str, scopes: &[&str]) -> RequestCtx {
    RequestCtx::new(
        "subj-1",
        ENV,
        Uuid::nil(),
        token_type,
        scopes.iter().map(|s| s.to_string()).collect(),
    )
}

/// An engine loaded with the service's declared scope-mirror set.
pub fn mirror_engine(service: &str, policies: &str, mode: PolicyMode) -> PolicyEngine {
    let engine = PolicyEngine::new(service);
    engine
        .load_from_rows(vec![row(
            service,
            "scope-mirror",
            policies,
            mode,
            PolicyOrigin::Platform,
        )])
        .expect("declared scope-mirror set must parse");
    engine
}

/// Assert that the declared mirror covers every action a handler declares.
///
/// This is the load-bearing check: an action a handler requires but the mirror
/// does not permit silently 403s in production, on a path no other test
/// exercises.
pub fn assert_mirror_covers(service: &str, policies: &str, actions: &[&str]) {
    let engine = mirror_engine(service, policies, PolicyMode::Enforced);
    for action in actions {
        let out = engine.evaluate(&ctx("user", &[*action]), &EvalTarget::new(*action));
        assert!(
            out.is_allow(),
            "action {action} is required by a handler but the declared scope-mirror does not permit it"
        );
    }
}

/// Assert the full policy contract for a service.
///
/// Runs every property the platform policy design requires of a service's
/// wiring, so a new service gets the whole contract from one call.
pub fn assert_policy_contract(service: &str, policies: &str, actions: &[&str]) {
    // 1. No policy set at all denies everything.
    let empty = PolicyEngine::new(service);
    let target = actions.first().copied().unwrap_or(service);
    assert!(
        !empty
            .evaluate(&ctx("user", &[target]), &EvalTarget::new(target))
            .is_allow(),
        "{service}: with no policy set nothing may be allowed"
    );

    // 2. The mirror permits its own grants when enforced.
    let enforced = mirror_engine(service, policies, PolicyMode::Enforced);
    assert!(
        enforced
            .evaluate(&ctx("user", &[target]), &EvalTarget::new(target))
            .is_allow(),
        "{service}: the declared mirror must permit the grants it declares"
    );

    // 3. Shadow mode never blocks (it observes, it does not enforce).
    let shadow = mirror_engine(service, policies, PolicyMode::Shadow);
    assert!(
        shadow
            .evaluate(&ctx("user", &[target]), &EvalTarget::new(target))
            .is_allow(),
        "{service}: shadow mode must never block"
    );

    // 4. An undeclared action is denied when enforced.
    let undeclared = format!("{service}:not-a-real-action:read");
    assert!(
        !enforced
            .evaluate(&ctx("user", &[&undeclared]), &EvalTarget::new(&undeclared))
            .is_allow(),
        "{service}: an action outside the mirror must be denied"
    );

    // 5. M2M tokens get the same decision as user tokens (parity).
    assert_eq!(
        enforced
            .evaluate(&ctx("user", &[target]), &EvalTarget::new(target))
            .is_allow(),
        enforced
            .evaluate(&ctx("m2m", &[target]), &EvalTarget::new(target))
            .is_allow(),
        "{service}: M2M and user tokens must reach the same decision"
    );

    // 6. Every handler-declared action is covered.
    assert_mirror_covers(service, policies, actions);

    // 7. The declared set passes the enrollment dry-run.
    sentin8::shield::runtime::dry_run_mirror(policies, "scope-mirror", service)
        .expect("the declared scope-mirror must permit its own grants");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal Cedar mirror that permits exactly one action, to prove the
    /// harness itself distinguishes coverage from non-coverage.
    const ONE_ACTION_MIRROR: &str = "\
permit(principal, action == Action::\"bank8:harness:thing:read\", resource) \
when { principal.scopes.contains(\"bank8:harness:thing:read\") };\n";

    #[test]
    fn the_harness_builds_an_engine_that_permits_a_declared_action() {
        let engine = mirror_engine("bank8:harness", ONE_ACTION_MIRROR, PolicyMode::Enforced);
        assert!(engine
            .evaluate(
                &ctx("user", &["bank8:harness:thing:read"]),
                &EvalTarget::new("bank8:harness:thing:read")
            )
            .is_allow());
    }

    #[test]
    fn the_harness_detects_an_uncovered_action() {
        // This is the failure the coverage check exists to catch: an action a
        // handler requires that the mirror never permits.
        let result = std::panic::catch_unwind(|| {
            assert_mirror_covers(
                "bank8:harness",
                ONE_ACTION_MIRROR,
                &["bank8:harness:thing:write"],
            );
        });
        assert!(
            result.is_err(),
            "the harness must fail when a handler action is not covered"
        );
    }

    #[test]
    fn the_harness_passes_a_fully_covered_service() {
        assert_mirror_covers(
            "bank8:harness",
            ONE_ACTION_MIRROR,
            &["bank8:harness:thing:read"],
        );
    }
}
