// The Kotlin host's checks of recovering with the identity key alone.
package pubky.dispatch.signer.tests

import java.nio.file.Files
import pubky.dispatch.signer.*

private const val SIGNER_BACKUP = "/priv/pubky-dispatch/v1/signer-backup.json"
private const val SERVICE = "https://dispatch.example"

/**
 * Check the recovery with the key alone, on a new store and in place, its refusals, and the provider
 * loss with the key (Dispatch spec 12.6, 12.8).
 */
suspend fun checkKeyRecovery() {
    var completed = 0
    fun verify(condition: Boolean, what: String) {
        require(condition, what)
        completed += 1
    }

    suspend fun refusal(call: suspend () -> Unit): RefusalKind? = try {
        call()
        null
    } catch (failure: SignerFfiException.Refused) {
        failure.kind
    }

    suspend fun invalid(call: suspend () -> Unit): Boolean = try {
        call()
        false
    } catch (failure: SignerFfiException.InvalidInput) {
        true
    }

    registerSampleProtocol()
    val root = Files.createTempDirectory("signer-key-recovery")
    try {
        val vault = MemoryVault().also { it.import() }
        val confirmed = UserConfirmation.SHOWN_AND_CONFIRMED
        step("key recovery: on a new store, in place, and refused") {
            val home = MemoryHomeserver()
            val (first, second, empty) = listOf("first", "second", "empty").map {
                Files.createDirectory(root.resolve(it))
            }
            FixtureService(seed(), home).use { service ->
                val old = service.createSigner(vault, FileStore(first), SERVICE)
                old.resume()
                home.delete(SIGNER_BACKUP)
                verify(refusal { service.restoreSigner(vault, FileStore(second), confirmed) } ==
                    RefusalKind.NO_BACKUP, "a restore without a backup is refused")

                val recovery = service.surveyKeyRecoveryNew(vault, FileStore(second), null)
                val shown = recovery.survey()
                verify(shown.origin == SERVICE && !shown.originSupplied &&
                    shown.signer.contentEquals(old.installId()), "the survey shows the service and its signer")
                verify(shown.backup == BackupFoundView.Missing && shown.kind == KeyRecoveryKindView.AtService,
                    "with no backup, at the service")
                verify(invalid { recovery.recover(listOf(ByteArray(15)), confirmed) },
                    "an App ID that isn't 16 bytes is refused")
                val recovered = recovery.recover(emptyList(), confirmed)
                verify(recovered.status() == SignerStatus.Signing, "the recovered install signs")
                verify(invalid { recovery.survey() }, "the survey is used once")

                home.delete(SIGNER_BACKUP)
                val taken = old.surveyKeyRecovery().recover(emptyList(), confirmed)
                verify(taken.version > shown.version && old.status() == SignerStatus.Signing,
                    "the old install recovers in place")
                verify(old.pendingKeyRecovery() == null, "with no recovery left pending")
                verify(refusal { old.cancelKeyRecovery(confirmed) } == RefusalKind.NO_PENDING_KEY_RECOVERY,
                    "a cancel with none pending is refused")
                signerEnd(recovered)
                signerEnd(old)

                verify(refusal { service.surveyKeyRecoveryNew(vault, FileStore(first), null) } ==
                    RefusalKind.ALREADY_SET_UP, "a survey of a store set up already is refused")
                verify(refusal {
                    service.surveyKeyRecoveryNew(vault, FileStore(empty), null)
                        .recoverOverUnusable(emptyList(), RecordsDiscardedConfirmation.SHOWN_AND_CONFIRMED)
                } == RefusalKind.NOT_SET_UP, "a recovery over the records of an empty store is refused")
            }
        }
        step("key recovery: a provider loss with the key") {
            val home = MemoryHomeserver()
            val lost = Files.createDirectory(root.resolve("lost"))
            FixtureService(seed(), home).use { service ->
                val old = service.createSigner(vault, FileStore(lost), SERVICE)
                old.resume()
                val before = old.identityDoc()!!
                signerEnd(old)
                service.loseIdentity()

                val loss = service.surveyProviderLossWithKey(vault, FileStore(lost), SERVICE)
                val shown = loss.survey()
                verify(shown.origin == SERVICE && shown.version == before.version &&
                    shown.kind == KeyRecoveryKindView.ProviderLoss(before.generation),
                    "the survey shows the generation declared lost")
                val recovered = loss.declare(emptyList(), confirmed)
                verify(recovered.status() == SignerStatus.Signing, "the declared loss ends with a signing install")
                verify(recovered.identityDoc()!!.generation > shown.generation, "at a later generation")
                verify(invalid { loss.survey() }, "its survey is used once")
                signerEnd(recovered)
            }
        }
        require(completed == 15, "every key recovery check ran")
    } finally {
        root.toFile().deleteRecursively()
    }
}
