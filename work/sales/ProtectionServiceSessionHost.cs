using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

internal sealed class ProtectionServiceSessionHost
{
    private readonly Func<ProtectionHostMessage, CancellationToken, IProtectionBrokerSession> brokerFactory;
    private readonly TimeSpan healthLease;

    internal ProtectionServiceSessionHost(Func<ProtectionHostMessage, IProtectionBrokerSession> brokerFactory,
        TimeSpan healthLease)
        : this((start, stop) => brokerFactory(start), healthLease)
    {
        if (brokerFactory == null) throw new ArgumentNullException("brokerFactory");
    }

    internal ProtectionServiceSessionHost(
        Func<ProtectionHostMessage, CancellationToken, IProtectionBrokerSession> brokerFactory,
        TimeSpan healthLease)
    {
        if (brokerFactory == null) throw new ArgumentNullException("brokerFactory");
        if (healthLease <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("healthLease");
        this.brokerFactory = brokerFactory;
        this.healthLease = healthLease;
    }

    internal static ProtectionServiceSessionHost CreateProduction()
    {
        return new ProtectionServiceSessionHost(
            new Func<ProtectionHostMessage, CancellationToken, IProtectionBrokerSession>(
                ProtectionBrokerSessionFactory.CreateProduction), TimeSpan.FromSeconds(30));
    }

    internal Task Handle(Stream pipe, ProtectionPipePeerIdentity peer, byte[] runToken,
        ProtectionHostMessage start, CancellationToken stop)
    {
        return ProtectionServiceRunHandler.Handle(pipe, runToken, start, brokerFactory, healthLease, stop);
    }

}
