import XCTest
#if SWIFT_PACKAGE
@testable import privacycommandCore
#else
@testable import privacycommand
#endif

/// Regression tests for `FlagsScanner` false positives.
///
/// Background: the Unleash rule used to include a bare `isEnabled` token, which
/// is the getter selector for `NSControl`/`UIControl.enabled` and ships as a
/// `__cstring` in essentially every Cocoa/SwiftUI binary — so any app matched
/// "Unleash" (e.g. Afolio, which has no feature-flag SDK at all). The fix:
/// vendor rules must key on vendor-*specific* tokens, never generic API names.
final class FlagsScannerTests: XCTestCase {

    /// Run the scanner over a single printable run and return the matched kinds.
    private func kinds(_ token: String) -> Set<FlagFinding.Kind> {
        Set(FlagsScanner.scan(data: Data(token.utf8)).findings.map(\.kind))
    }

    // MARK: - The false positive that started this

    func testBareIsEnabledIsNotUnleash() {
        // `isEnabled` is a ubiquitous Cocoa selector — it must produce NO
        // feature-flag attribution at all, least of all Unleash.
        let k = kinds("isEnabled")
        XCTAssertFalse(k.contains(.unleash), "bare isEnabled must not be attributed to Unleash")
        XCTAssertTrue(k.isEmpty, "bare isEnabled should match no flag rule, got \(k)")
    }

    func testGenericControlSelectorsDoNotMatchUnleash() {
        for token in ["setIsEnabled:", "isUserInteractionEnabled", "enabled"] {
            XCTAssertFalse(kinds(token).contains(.unleash),
                           "\(token) must not be attributed to Unleash")
        }
    }

    // MARK: - Real Unleash signals still detected

    func testGenuineUnleashTokensStillMatch() {
        for token in ["UnleashClient", "unleash_toggle", "unleash_api", "unleash_context", "getunleash.io"] {
            XCTAssertTrue(kinds(token).contains(.unleash), "\(token) should still flag Unleash")
        }
    }

    // MARK: - PostHog: generic flag methods demoted to generic, vendor tokens kept

    func testGenericFlagMethodsAreGenericNotPostHog() {
        for token in ["getFeatureFlag", "isFeatureEnabled"] {
            let k = kinds(token)
            XCTAssertTrue(k.contains(.featureFlag), "\(token) should be a generic feature-flag signal")
            XCTAssertFalse(k.contains(.posthogFlag), "\(token) must NOT be attributed to PostHog specifically")
        }
    }

    func testGenuinePostHogTokenStillMatches() {
        XCTAssertTrue(kinds("PHGPostHog").contains(.posthogFlag))
        XCTAssertTrue(kinds("posthog").contains(.posthogFlag))
    }

    // MARK: - Sanity: unrelated strings stay quiet, real generic flags still fire

    func testUnrelatedStringsProduceNoFindings() {
        for token in ["RebrickableInventory", "priceGuide.reloadVariant", "CheckboxToggleStyle"] {
            XCTAssertTrue(kinds(token).isEmpty, "\(token) should not match any flag rule, got \(kinds(token))")
        }
    }

    func testRealGenericFeatureFlagsStillFire() {
        XCTAssertTrue(kinds("feature_flag").contains(.featureFlag))
        XCTAssertTrue(kinds("FeatureToggle").contains(.featureFlag))
    }

    func testEveryRulePrefixReachesItsMatcher() {
        let cases: [(FlagFinding.Kind, [String])] = [
            (.trialState, ["is_trial", "haslicense", "IsTrialActive"]),
            (.trialExpiry, ["trialExpiration", "days_left"]),
            (.subscription, ["subscription_expiry"]),
            (.licenseKey, ["licensekey", "activation_code", "registration_id"]),
            (.proPremium, ["pro_mode", "premiumfeature", "paid_user"]),
            (.launchDarkly, ["LDClient", "launchdarkly", "LaunchDarkly", "ld_user"]),
            (.optimizely, ["OptimizelyClient", "optly", "OPTIMIZELY"]),
            (.firebaseRemoteConfig, ["FIRRemoteConfig", "firebase_remote_config", "getRemoteConfig"]),
            (.posthogFlag, ["PHGPostHog", "posthog"]),
            (.statsig, ["StatsigClient", "statsig", "checkGate", "getDynamicConfig"]),
            (.unleash, ["UnleashClient", "getunleash", "unleash_api"]),
            (.featureFlag, ["feature_flag", "FeatureFlags", "kFeature_1", "isFeatureEnabled", "getFeatureFlag"]),
            (.experiment, ["experiment_id", "abTest", "variant_name", "treatment_group"]),
            (.debugFlag, ["DEBUG_MODE", "isDebug_1", "debug_enabled", "kDebugTest"]),
            (.internalOnly, ["internal_build", "staffonly", "employee_build"])
        ]
        for (kind, words) in cases {
            for word in words {
                let findings = FlagsScanner.scan(data: Data("!\(word)!".utf8)).findings
                XCTAssertEqual(findings.map(\.kind), [kind], word)
                XCTAssertEqual(findings.map(\.rawMatch), [word], word)
            }
        }
    }

    func testRunBoundariesFirstMatchRuleOrderingAndDeduplication() {
        let runs = [
            "isDebugLater:statsig:haslicense:is_trial:IsTrialActive:featureFlag:FeatureToggle",
            "xstatsig _feature_flag kFeature abTest9 9DEBUG_MODE is_trial_extra",
            "isDebugLater featureFlag",
            "isDebugNew.OPTIMIZELY[abTest]"
        ]
        let bytes = Data(runs.joined(separator: "\0").utf8)
        XCTAssertEqual(FlagsScanner.scan(data: bytes).findings.map(\.rawMatch), [
            "haslicense", "IsTrialActive", "statsig", "featureFlag", "isDebugLater",
            "OPTIMIZELY", "abTest", "isDebugNew"
        ])
    }
}
