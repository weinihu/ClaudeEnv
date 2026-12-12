using System;

internal static class ProtectionDisconnectCoordinator
{
    internal static void OnBrokerDisconnected(Action terminateAndWaitJob, Action closeDynamicWfpPermit,
        Action removePersistentWfpState)
    {
        terminateAndWaitJob();
        closeDynamicWfpPermit();
        removePersistentWfpState();
    }

    internal static void OnServiceDisconnected(Action terminateAndWaitJob)
    {
        terminateAndWaitJob();
    }
}
