using System;
using System.Collections.Generic;

internal static class ProtectionServiceRecoveryCoordinator
{
    internal static void Recover(IEnumerable<ProtectionSessionJournal> journals,
        Action<WindowsWfpPolicyIdentity> removeWfpState, Func<string, string, bool> removeAppContainerProfile,
        Action<WindowsWfpPolicyIdentity, string, string> removeJournal)
    {
        if (journals == null) throw new ArgumentNullException("journals");
        if (removeWfpState == null) throw new ArgumentNullException("removeWfpState");
        if (removeAppContainerProfile == null) throw new ArgumentNullException("removeAppContainerProfile");
        if (removeJournal == null) throw new ArgumentNullException("removeJournal");

        foreach (var journal in journals)
        {
            if (journal == null) throw new InvalidOperationException("A protected session recovery journal is missing.");
            removeWfpState(journal.Identity);
            if (!removeAppContainerProfile(journal.UserSid, journal.AppContainerProfileName)) continue;
            removeJournal(journal.Identity, journal.AppContainerProfileName, journal.UserSid);
        }
    }
}
