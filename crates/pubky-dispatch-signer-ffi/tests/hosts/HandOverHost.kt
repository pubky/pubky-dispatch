// The Kotlin host's checks of handing the identity over to another signer, its abort, the
// take-over on the new install, and a take-back.
package pubky.dispatch.signer.tests

import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import pubky.dispatch.signer.*

private const val HAND_OVER_BACKUP_PATH = "/priv/pubky-dispatch/v1/signer-backup.json"
private const val HAND_OVER_ORIGIN = "https://dispatch.example"

/** A Homeserver in memory whose writes of one path can be made to fail. */
class SwitchingHomeserver : HostHomeserver {
    private val files = ConcurrentHashMap<String, ByteArray>()
    @Volatile var failingPut: String? = null

    override suspend fun get(path: String, limit: ULong): ByteArray? = files[path]?.copyOf()

    override suspend fun put(path: String, bytes: ByteArray) {
        if (path == failingPut) throw HomeserverFailure.Other()
        files[path] = bytes.copyOf()
    }

    override suspend fun delete(path: String) {
        files.remove(path)
    }
}

/**
 * A vault holding the fixed test keys of the fixture's joined app `index`: 32 bytes
 * `10 + index`, then 32 bytes `50 + index`.
 */
private fun appKeysVault(index: Int): MemoryVault = MemoryVault().also {
    it.replace(ByteArray(32) { (10 + index).toByte() } + ByteArray(32) { (50 + index).toByte() })
    it.loadLength = 64
}

/** A vault for the one-time key of a hand-over: 64 bytes, on this device only in a real host. */
private fun handOverKeyVault(): MemoryVault = MemoryVault().also { it.loadLength = 64 }

/** A vault holding what `vault` holds, whose deletions fail as while the device is locked. */
private fun lockedHandOverKeyVault(vault: MemoryVault): MemoryVault =
    MemoryVault("delete", VaultFailure.Locked()).also {
        it.replace(requireNotNull(vault.holds()))
        it.loadLength = 64
    }

/** The refusal `failure` carries, directly or as a take-over's failure. */
private fun refusalKind(failure: Throwable): RefusalKind? = when (failure) {
    is SignerFfiException.Refused -> failure.kind
    is TakeOverException.Failed -> refusalKind(failure.error)
    else -> null
}

/**
 * Check the hand-over, its abort, the take-over after an interruption, and a take-back
 * (Dispatch spec 12.8, Dispatch wire 3.12).
 */
suspend fun checkHandOver() {
    var completed = 0
    fun verify(condition: Boolean, what: String) {
        require(condition, what)
        completed += 1
    }

    registerSampleProtocol()
    val root = Files.createTempDirectory("signer-hand-over")
    try {
        val dirs = listOf("old", "new", "back-old", "back-new").map { root.resolve(it).also(Files::createDirectory) }

        step("hand-over: interrupted, aborted, then taken over after an interruption") {
            FixtureService(seed(), SwitchingHomeserver()).use { service ->
                val oldVault = MemoryVault().also { it.import() }
                val old = service.createSignerWithJoinedApps(oldVault, FileStore(dirs[0]), HAND_OVER_ORIGIN, 1u)
                val appId = service.joinedAppIds()[0]
                val handed = old.identityDoc() ?: throw IllegalStateException("the old install's identity document")
                val unasked = try {
                    old.handOverTo(fixtureSampleAppRequest(false).request, UserConfirmation.SHOWN_AND_CONFIRMED)
                    null
                } catch (failure: SignerFfiException) {
                    refusalKind(failure)
                }
                verify(unasked == RefusalKind.NO_HAND_OVER_ASKED, "a request that asks for no hand-over is refused")
                val oneTime = handOverKeyVault()
                val request = service.joinedAppHandOverRequest(0u, newHandOverKey(oneTime))

                // The hand-over's answer is lost: it is kept, and sent again.
                service.loseNextHandOverAnswer()
                val lost = try {
                    old.handOverTo(request, UserConfirmation.SHOWN_AND_CONFIRMED)
                    false
                } catch (_: SignerFfiException) {
                    true
                }
                verify(lost, "a hand-over whose answer was lost fails")
                val kept = old.status()
                verify(kept is SignerStatus.HandingOver && kept.toApp.contentEquals(appId), "the hand-over is kept")
                old.resume()
                val outcome = old.abortHandOver(UserConfirmation.SHOWN_AND_CONFIRMED)
                verify(
                    outcome is HandOverAbortOutcome.Aborted && outcome.version == handed.version + 2uL,
                    "the abort wins at the version plus 2",
                )
                verify(outcome.toString() == "HandOverAbortOutcome(<redacted>)", "the outcome's description is redacted")
                verify(old.status() == SignerStatus.Signing, "the old install signs again")

                // Handed over again; the new install's first delivery loses its answer.
                old.handOverTo(request, UserConfirmation.SHOWN_AND_CONFIRMED)
                val app = service.joinedAppReceiving(0u)
                verify(app.toString() == "ReceivingAppInfo(<redacted>)", "the app's facts are redacted")
                val newVault = MemoryVault()
                val missing = try {
                    service.receiveHandOver(newVault, FileStore(dirs[1]), MemoryVault(), oneTime, app)
                    null
                } catch (failure: TakeOverException.AppKeys) {
                    failure
                }
                verify(missing?.kind == KeyFailure.MISSING, "the app's missing keys are named as such")
                verify(missing.toString().lowercase().contains("missing"), "the app-key failure is described")
                service.loseNextIdentityAnswer()
                val interrupted = try {
                    service.receiveHandOver(newVault, FileStore(dirs[1]), appKeysVault(0), oneTime, app)
                    false
                } catch (_: TakeOverException.Failed) {
                    true
                }
                verify(interrupted, "an interrupted take-over fails")
                verify(newVault.holds() == null, "the key isn't stored before the delivery won")

                // It wins, but the one-time key can't be deleted: the next start opens the signer,
                // whose vault holds the key now, and finds that the take-over isn't over.
                val undeleted = try {
                    service.resumeTakeOver(
                        newVault, FileStore(dirs[1]), lockedHandOverKeyVault(oneTime), old.identity(),
                    ).close()
                    null
                } catch (failure: TakeOverException.Failed) {
                    failure.error
                }
                verify(undeleted is SignerFfiException.HandOverKey, "a one-time key that stays stops the take-over")
                service.openSigner(newVault, FileStore(dirs[1])).use { started ->
                    verify(started.status() == SignerStatus.TakingOver, "the start finds the take-over")
                    val refused = try {
                        started.resume()
                        null
                    } catch (failure: SignerFfiException) {
                        refusalKind(failure)
                    }
                    verify(refused == RefusalKind.TAKING_OVER, "only the take-over's own call goes on with it")
                    signerEnd(started)
                }
                service.resumeTakeOver(newVault, FileStore(dirs[1]), oneTime, old.identity()).use { new ->
                    verify(new.status() == SignerStatus.Signing, "the resumed take-over signs")
                    verify(newVault.holds()?.contentEquals(seed()) == true, "the new install's vault holds the key")
                    verify(oneTime.holds() == null, "the one-time key is deleted")
                    val named = try {
                        old.resume()
                        null
                    } catch (failure: SignerFfiException.HandedOver) {
                        failure.install
                    }
                    verify(named?.contentEquals(new.installId()) == true, "the old install finds the new one")
                    verify(oldVault.holds() == null, "the old install deleted the key")
                    signerEnd(new)
                }
                // Handed over, its records are gone: whatever the shutdown answers, it is closed.
                try {
                    old.shutdown()
                } catch (_: SignerFfiException) {
                }
                old.close()
            }
        }

        step("hand-over: taken back from a new signer lost before its backup") {
            val home = SwitchingHomeserver()
            FixtureService(seed(), home).use { service ->
                val oldVault = MemoryVault().also { it.import() }
                service.createSignerWithJoinedApps(oldVault, FileStore(dirs[2]), HAND_OVER_ORIGIN, 1u).use { old ->
                    val oneTime = handOverKeyVault()
                    val request = service.joinedAppHandOverRequest(0u, newHandOverKey(oneTime))
                    old.handOverTo(request, UserConfirmation.SHOWN_AND_CONFIRMED)
                    home.failingPut = HAND_OVER_BACKUP_PATH
                    val won = service.receiveHandOver(
                        MemoryVault(), FileStore(dirs[3]), appKeysVault(0), oneTime, service.joinedAppReceiving(0u),
                    ).use { new ->
                        val doc = new.identityDoc()
                        new.shutdown()
                        doc
                    }
                    home.failingPut = null
                    val unproven = try {
                        old.resume()
                        null
                    } catch (failure: SignerFfiException) {
                        refusalKind(failure)
                    }
                    verify(unproven == RefusalKind.SUCCESSOR_UNPROVEN, "the successor is unproven")
                    verify(oldVault.holds()?.contentEquals(seed()) == true, "the old install keeps the key")
                    val back = old.takeBack(UserConfirmation.SHOWN_AND_CONFIRMED)
                    verify(back.version > (won?.version ?: ULong.MAX_VALUE), "the take-back is above the new signer's version")
                    verify(old.status() == SignerStatus.Signing, "the old install signs again")
                    signerEnd(old)
                }
            }
        }
        require(completed == 23, "every hand-over check ran")
    } finally {
        root.toFile().deleteRecursively()
    }
}
