using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

internal sealed class ProtectionServiceSessionHost
{
    private readonly Func<ProtectionHostMessage, CancellationToken, IProtectionBrokerSession> brokerFactory;
    private readonly Func<ProtectionHostMessage, ProtectionPipePeerIdentity, CancellationToken, IProtectionBrokerSession> peerBrokerFactory;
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
        this.peerBrokerFactory = null;
        this.healthLease = healthLease;
    }

    internal ProtectionServiceSessionHost(
        Func<ProtectionHostMessage, ProtectionPipePeerIdentity, CancellationToken, IProtectionBrokerSession> brokerFactory,
        TimeSpan healthLease)
    {
        if (brokerFactory == null) throw new ArgumentNullException("brokerFactory");
        if (healthLease <= TimeSpan.Zero) throw new ArgumentOutOfRangeException("healthLease");
        this.peerBrokerFactory = brokerFactory;
        this.brokerFactory = null;
        this.healthLease = healthLease;
    }

    internal static ProtectionServiceSessionHost CreateProduction()
    {
        return new ProtectionServiceSessionHost(
            new Func<ProtectionHostMessage, ProtectionPipePeerIdentity, CancellationToken, IProtectionBrokerSession>(
                ProtectionBrokerSessionFactory.CreateProduction), TimeSpan.FromSeconds(30));
    }

    internal Task Handle(Stream pipe, ProtectionPipePeerIdentity peer, byte[] runToken,
        ProtectionHostMessage start, CancellationToken stop)
    {
        if (peerBrokerFactory != null)
            return ProtectionServiceRunHandler.Handle(pipe, runToken, start, peerBrokerFactory, peer, healthLease, stop);
        return ProtectionServiceRunHandler.Handle(pipe, runToken, start, brokerFactory, healthLease, stop);
    }

}
