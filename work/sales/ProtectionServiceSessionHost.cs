using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

internal sealed class ProtectionServiceSessionHost
{
    private readonly Func<ProtectionHostMessage, IProtectionBrokerSession> brokerFactory;
    private readonly TimeSpan healthLease;

    internal ProtectionServiceSessionHost(Func<ProtectionHostMessage, IProtectionBrokerSession> brokerFactory,
        TimeSpan healthLease)
    {
        if (brokerFactory == null) throw new ArgumentNullException("brokerFactory");
        if (healthLease <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("healthLease");
        this.brokerFactory = brokerFactory;
        this.healthLease = healthLease;
    }

    internal static ProtectionServiceSessionHost CreateProduction()
    {
        return new ProtectionServiceSessionHost(CreateUnavailableBroker, TimeSpan.FromSeconds(30));
    }

    internal Task Handle(Stream pipe, ProtectionPipePeerIdentity peer, byte[] runToken,
        ProtectionHostMessage start, CancellationToken stop)
    {
        return ProtectionServiceRunHandler.Handle(pipe, runToken, start, brokerFactory, healthLease, stop);
    }

    private static IProtectionBrokerSession CreateUnavailableBroker(ProtectionHostMessage start)
    {
        throw new InvalidOperationException(
            "The protected broker session host is not installed. Claude remains blocked until the signed broker is available.");
    }
}
