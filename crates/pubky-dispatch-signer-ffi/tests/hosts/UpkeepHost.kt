// The Kotlin host's checks of periodic upkeep, revocations, departures, purging and full bundles.
package pubky.dispatch.signer.tests

import java.nio.file.Files
import pubky.dispatch.signer.*

/** Check run_due, open_attempts, revoke, complete_removals, purge_removed and serve_full_bundles. */
suspend fun checkUpkeep() {
    var completed = 0
    fun verify(condition: Boolean, what: String) {
        require(condition, what)
        completed += 1
    }

    registerSampleProtocol()
    val root = Files.createTempDirectory("signer-upkeep")
    try {
        val vault = MemoryVault().also { it.import() }
        step("upkeep: revoke, purge, depart, full bundles and run_due") {
            FixtureService(seed(), MemoryHomeserver()).use { service ->
                service.createSignerWithJoinedApps(vault, FileStore(root), "https://dispatch.example", 3u).use { signer ->
                    val ids = service.joinedAppIds()
                    verify(ids.size == 3, "three joined apps")
                    val first = ids[0]
                    val second = ids[1]
                    val third = ids[2]

                    val shortAttempts = try {
                        signer.openAttempts(ByteArray(15))
                        false
                    } catch (_: SignerFfiException.InvalidInput) {
                        true
                    }
                    verify(shortAttempts, "short app ID is refused for openAttempts")

                    val shortRevoke = try {
                        signer.revoke(ByteArray(15), null, UserConfirmation.SHOWN_AND_CONFIRMED)
                        false
                    } catch (_: SignerFfiException.InvalidInput) {
                        true
                    }
                    verify(shortRevoke, "short app ID is refused for revoke")

                    val shortPurge = try {
                        signer.purgeRemoved(ByteArray(15))
                        false
                    } catch (_: SignerFfiException.InvalidInput) {
                        true
                    }
                    verify(shortPurge, "short app ID is refused for purgeRemoved")

                    verify(signer.openAttempts(first) == 0uL, "joined app has no open attempts")
                    verify(!signer.completeRemovals(), "no removals pending initially")
                    verify(signer.serveFullBundles().isEmpty(), "no full-bundle requests pending initially")
                    val idle = signer.runDue()
                    verify(idle.toString() == "RunDueView(<redacted>)", "RunDueView description is redacted")
                    verify(!idle.moreDue, "idle run_due leaves nothing due")

                    val notRemoved = try {
                        signer.purgeRemoved(first)
                        false
                    } catch (failure: SignerFfiException.Refused) {
                        failure.kind == RefusalKind.NOT_REMOVED
                    }
                    verify(notRemoved, "purging a listed app is refused as not removed")

                    service.requestFullBundle(third)
                    val served = signer.serveFullBundles()
                    verify(served.size == 1 && served[0].contentEquals(third), "serveFullBundles answers pending request")
                    verify(signer.serveFullBundles().isEmpty(), "serveFullBundles clears answered request")

                    val before = checkNotNull(signer.identityDoc()) { "missing doc before revoke" }
                    val earlier = 1_000_000uL
                    val revoked = signer.revoke(first, earlier, UserConfirmation.SHOWN_AND_CONFIRMED)
                    verify(revoked.version == before.version + 1uL, "revoke delivers a new version")
                    val firstView = signer.apps().single { it.appId.contentEquals(first) }
                    verify(
                        firstView.standing == AppStandingView.Removed && firstView.distrustFrom == earlier,
                        "revoked app is removed with earlier distrust_from",
                    )

                    val notListed = try {
                        signer.revoke(first, null, UserConfirmation.SHOWN_AND_CONFIRMED)
                        false
                    } catch (failure: SignerFfiException.Refused) {
                        failure.kind == RefusalKind.NOT_LISTED
                    }
                    verify(notListed, "revoking an already-removed app is refused as not listed")

                    val purged = signer.purgeRemoved(first)
                    verify(purged.version == revoked.version + 1uL, "purgeRemoved delivers a new version")
                    verify(signer.apps().none { it.appId.contentEquals(first) }, "purged app is no longer in apps()")

                    service.appLeave(second)
                    verify(signer.completeRemovals(), "completeRemovals finishes departure")
                    verify(!signer.completeRemovals(), "completeRemovals is idle afterwards")
                    val secondView = signer.apps().single { it.appId.contentEquals(second) }
                    verify(secondView.standing == AppStandingView.Removed, "departed app is removed")

                    service.requestFullBundle(third)
                    val due = signer.runDue()
                    verify(!due.moreDue && signer.serveFullBundles().isEmpty(), "runDue serves pending full bundle")

                    signerEnd(signer)
                }
            }
        }
        require(completed == 21, "every upkeep check ran")
    } finally {
        root.toFile().deleteRecursively()
    }
}
