package dev.vanguard.android.storage

import android.content.Context
import dev.vanguard.protocol.AuthenticatedSessionProtocol

/**
 * Native Android composition for the authenticated peer-session protocol.
 *
 * The caller supplies the native identity signer/verifier and the active,
 * fail-closed campus author policy. Replay claims are persisted by Room.
 * Nearby is intentionally not referenced or wired here.
 */
class AndroidAuthenticatedPeerSessionRuntime(
    context: Context,
    private val identity: AuthenticatedSessionProtocol.IdentitySigner,
    private val verifier: AuthenticatedSessionProtocol.IdentityVerifier,
    private val authorTrustPolicy: AuthenticatedSessionProtocol.AuthorTrustPolicy,
    epochClock: () -> Long
) {
    private val timePolicy = AuthenticatedSessionProtocol.HandshakeTimePolicy(epochClock)
    private val replayGuard = createAndroidPeerHandshakeReplayGuard(
        context = context,
        epochClock = epochClock,
        retentionMillis = AuthenticatedSessionProtocol.MIN_REPLAY_RETENTION_MILLIS
    )

    fun begin(): AuthenticatedSessionProtocol.PendingInitiatorHandshake =
        AuthenticatedSessionProtocol.begin(identity, timePolicy)

    fun accept(
        hello: AuthenticatedSessionProtocol.Hello
    ): AuthenticatedSessionProtocol.ResponderResult =
        AuthenticatedSessionProtocol.accept(
            candidateHello = hello,
            identity = identity,
            verifier = verifier,
            authorTrustPolicy = authorTrustPolicy,
            replayGuard = replayGuard,
            timePolicy = timePolicy
        )
}
