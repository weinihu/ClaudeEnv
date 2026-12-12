using System;
using System.Threading;

internal sealed class ProtectionPipeAuthenticator
{
    internal const int RunTokenLength = 32;

    private readonly string expectedUserSid;
    private readonly string expectedLogonSid;
    private readonly int expectedSessionId;
    private readonly byte[] expectedRunToken;
    private int uiPeerAuthorized;

    internal ProtectionPipeAuthenticator(string expectedUserSid, string expectedLogonSid, int expectedSessionId,
        byte[] expectedRunToken)
    {
        if (String.IsNullOrWhiteSpace(expectedUserSid)) throw new ArgumentException("The expected user SID is required.", "expectedUserSid");
        if (String.IsNullOrWhiteSpace(expectedLogonSid)) throw new ArgumentException("The expected logon SID is required.", "expectedLogonSid");
        if (expectedSessionId < 0) throw new ArgumentOutOfRangeException("expectedSessionId");
        if (expectedRunToken == null || expectedRunToken.Length != RunTokenLength)
            throw new ArgumentException("The run token must contain 32 bytes.", "expectedRunToken");

        this.expectedUserSid = expectedUserSid;
        this.expectedLogonSid = expectedLogonSid;
        this.expectedSessionId = expectedSessionId;
        this.expectedRunToken = (byte[])expectedRunToken.Clone();
    }

    internal void AuthorizeUiPeer(ProtectionPipePeerIdentity peer, byte[] presentedRunToken)
    {
        if (peer == null || !MatchesIdentity(peer, peer.PipeClientProcessId, expectedUserSid, expectedLogonSid, expectedSessionId) ||
            !MatchesToken(presentedRunToken))
            throw new UnauthorizedAccessException("The UI control pipe client failed authentication.");
        if (Interlocked.CompareExchange(ref uiPeerAuthorized, 1, 0) != 0)
            throw new UnauthorizedAccessException("The run already has an authenticated UI control pipe client.");
    }

    internal static void AuthorizeBrokerPeer(ProtectionPipePeerIdentity expectedBroker,
        ProtectionPipePeerIdentity peer, int retainedBrokerHandlePid)
    {
        if (expectedBroker == null ||
            !MatchesIdentity(expectedBroker, retainedBrokerHandlePid, expectedBroker.UserSid, expectedBroker.LogonSid, expectedBroker.SessionId) ||
            !MatchesIdentity(peer, retainedBrokerHandlePid, expectedBroker.UserSid, expectedBroker.LogonSid, expectedBroker.SessionId))
            throw new UnauthorizedAccessException("The broker control pipe client failed authentication.");
    }

    internal static void AuthorizeBrokerPeer(ProtectionPipePeerIdentity expectedBroker,
        ProtectionPipePeerIdentity peer, int retainedBrokerHandlePid, ProtectionPipePeerIdentity expectedUi)
    {
        if (expectedUi == null || expectedBroker == null ||
            !MatchesIdentity(expectedBroker, retainedBrokerHandlePid, expectedUi.UserSid, expectedUi.LogonSid, expectedUi.SessionId) ||
            !MatchesIdentity(peer, retainedBrokerHandlePid, expectedUi.UserSid, expectedUi.LogonSid, expectedUi.SessionId))
            throw new UnauthorizedAccessException("The broker control pipe client failed authentication.");
    }

    private static bool MatchesIdentity(ProtectionPipePeerIdentity peer, int processId, string userSid, string logonSid, int sessionId)
    {
        return peer != null && processId > 0 && peer.PipeClientProcessId == processId && peer.OpenedProcessId == processId &&
            !String.IsNullOrWhiteSpace(userSid) && String.Equals(peer.UserSid, userSid, StringComparison.Ordinal) &&
            !String.IsNullOrWhiteSpace(logonSid) && String.Equals(peer.LogonSid, logonSid, StringComparison.Ordinal) &&
            sessionId >= 0 && peer.SessionId == sessionId;
    }

    private bool MatchesToken(byte[] presentedRunToken)
    {
        if (presentedRunToken == null || presentedRunToken.Length != RunTokenLength) return false;
        int difference = 0;
        for (int index = 0; index < RunTokenLength; index++)
            difference |= expectedRunToken[index] ^ presentedRunToken[index];
        return difference == 0;
    }
}
