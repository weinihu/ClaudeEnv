using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

internal sealed class WindowsWfpPolicySession : IDisposable
{
    private const uint RpcCAuthnWinnt = 10;
    private const uint DynamicSessionFlag = 1;
    private const uint PersistentObjectFlag = 1;
    private const uint FwpActionBlock = 0x00000001;
    private const uint FwpActionPermit = 0x00000002;
    private const uint FwpActionTerminating = 0x00001000;
    private const uint FwpMatchEqual = 0;
    private const uint FwpUint8 = 1;
    private const uint FwpUint16 = 2;
    private const uint FwpUint64 = 4;
    private const uint FwpSid = 13;
    private const uint FwpV4AddressMask = 0x00000100;
    private const uint ClearActionRightFlag = 0x00000008;
    private const uint FilterNotFound = 0x80320003;
    private const uint ProviderNotFound = 0x80320005;
    private const uint SublayerNotFound = 0x80320007;
    private const uint LoopbackHostOrder = 0x7f000001;
    private const byte Ipv4TcpFilterIndex = 1;
    private const byte Ipv4UdpFilterIndex = 2;
    private const byte Ipv6TcpFilterIndex = 3;
    private const byte Ipv6UdpFilterIndex = 4;
    private const byte AdapterPermitFilterIndex = 5;
    private const string ServiceName = "ClaudeEnvProtection";
    private static readonly byte[] ProviderMarker = Encoding.ASCII.GetBytes("ClaudeEnv-WFP-v1");
    private static readonly Guid ConnectV4LayerKey = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid ConnectV6LayerKey = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid PackageConditionKey = new Guid("71bc78fa-f17c-4997-a602-6abb261f351c");
    private static readonly Guid RemoteAddressConditionKey = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid RemotePortConditionKey = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    private static readonly Guid ProtocolConditionKey = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");

    private WfpSession persistentEngine;
    private WfpSession dynamicEngine;
    private bool persistentStateInstalled;
    private bool disposed;

    internal static Guid ConnectV4Layer { get { return ConnectV4LayerKey; } }
    internal static Guid ConnectV6Layer { get { return ConnectV6LayerKey; } }

    internal string AppContainerSid { get; private set; }
    internal int AdapterPort { get; private set; }
    internal WindowsWfpPolicyIdentity Identity { get; private set; }

    private WindowsWfpPolicySession(string appContainerSid, int adapterPort, WindowsWfpPolicyIdentity identity)
    {
        AppContainerSid = appContainerSid;
        AdapterPort = adapterPort;
        Identity = identity;
    }

    internal static WindowsWfpPolicyIdentity Prepare(string appContainerSid, int adapterPort)
    {
        var runId = Guid.NewGuid();
        var filters = BuildFilterPlan(appContainerSid, adapterPort, runId);
        return CreateIdentity(filters[0].PackageSid, adapterPort, runId, filters);
    }

    internal static WindowsWfpPolicySession Create(WindowsWfpPolicyIdentity identity)
    {
        ValidateIdentity(identity);
        return new WindowsWfpPolicySession(identity.AppContainerSid, identity.AdapterPort, identity);
    }

    internal void Install()
    {
        var filters = BuildFilterPlan(Identity.AppContainerSid, Identity.AdapterPort, Identity.RunId);
        try
        {
            InstallPersistentBlocks(filters.Where(filter => filter.Persistent).ToArray());
            InstallDynamicPermit(filters.Single(filter => filter.Permit));
        }
        catch (Exception startError)
        {
            try { Dispose(); }
            catch (Exception cleanupError)
            {
                var nestedCleanup = cleanupError as WindowsWfpPolicyCleanupException;
                var retryCleanup = nestedCleanup == null
                    ? (Action)(() => Dispose())
                    : WindowsWfpPolicyCleanupException.CombineRetry(nestedCleanup.RetryCleanup, () => Dispose());
                throw new WindowsWfpPolicyCleanupException(
                    "WFP policy startup and rollback both failed. Retry cleanup before removing the recovery journal.",
                    new AggregateException(startError, cleanupError),
                    retryCleanup);
            }
            throw;
        }
    }

    internal static IList<WindowsWfpFilterSpec> BuildFilterPlan(string appContainerSid, int adapterPort, Guid runId)
    {
        var normalizedSid = ValidateAppContainerSid(appContainerSid);
        ValidateAdapterPort(adapterPort);
        if (runId == Guid.Empty) throw new ArgumentException("The WFP run identifier must not be empty.", "runId");

        var providerKey = GetProviderKey(runId);
        var sublayerKey = GetSublayerKey(runId);
        return new List<WindowsWfpFilterSpec> {
            CreateBlockSpec(runId, providerKey, sublayerKey, normalizedSid, Ipv4TcpFilterIndex, ConnectV4LayerKey, 6),
            CreateBlockSpec(runId, providerKey, sublayerKey, normalizedSid, Ipv4UdpFilterIndex, ConnectV4LayerKey, 17),
            CreateBlockSpec(runId, providerKey, sublayerKey, normalizedSid, Ipv6TcpFilterIndex, ConnectV6LayerKey, 6),
            CreateBlockSpec(runId, providerKey, sublayerKey, normalizedSid, Ipv6UdpFilterIndex, ConnectV6LayerKey, 17),
            new WindowsWfpFilterSpec {
                RunId = runId,
                ProviderKey = providerKey,
                SublayerKey = sublayerKey,
                FilterKey = GetFilterKey(runId, AdapterPermitFilterIndex),
                PackageSid = normalizedSid,
                Permit = true,
                Persistent = false,
                HardAction = true,
                LayerKey = ConnectV4LayerKey,
                Protocol = 6,
                RemoteAddress = LoopbackHostOrder,
                RemotePort = (ushort)adapterPort
            }
        };
    }

    internal static Guid GetProviderKey(Guid runId)
    {
        return DeriveKey(runId, 0xa1);
    }

    internal static Guid GetSublayerKey(Guid runId)
    {
        return DeriveKey(runId, 0xa2);
    }

    internal static Guid GetFilterKey(Guid runId, byte filterIndex)
    {
        if (filterIndex < Ipv4TcpFilterIndex || filterIndex > AdapterPermitFilterIndex)
            throw new ArgumentOutOfRangeException("filterIndex");
        return DeriveKey(runId, filterIndex);
    }

    internal static void RemovePersistentState(WindowsWfpPolicyIdentity identity)
    {
        ValidateIdentity(identity);
        var recoverySessionKey = Guid.NewGuid();
        var providerKey = identity.ProviderKey;
        var sublayerKey = identity.SublayerKey;
        var engine = WfpSession.Open(recoverySessionKey, false, "ClaudeEnv recovery", "Remove owned WFP state");
        Exception removalError = null;
        try
        {
            var transactionOpen = false;
            try
            {
                ThrowWfpError(FwpmTransactionBegin0(engine.Handle, 0), "FwpmTransactionBegin0");
                transactionOpen = true;
                IntPtr providerPointer;
                var providerResult = FwpmProviderGetByKey0(engine.Handle, ref providerKey, out providerPointer);
                if (providerResult == ProviderNotFound)
                {
                    ThrowWfpError(FwpmTransactionCommit0(engine.Handle), "FwpmTransactionCommit0");
                    transactionOpen = false;
                }
                else
                {
                    ThrowWfpError(providerResult, "FwpmProviderGetByKey0");
                    try
                    {
                        var provider = (FwpmProvider0)Marshal.PtrToStructure(providerPointer, typeof(FwpmProvider0));
                        if (!ProviderIsOwned(provider, identity.ProviderKey))
                            throw new InvalidOperationException("The WFP provider does not carry the ClaudeEnv ownership marker.");
                    }
                    finally { FwpmFreeMemory0(ref providerPointer); }

                    VerifySublayerOwner(engine.Handle, identity);
                    foreach (var filterKey in identity.PersistentFilterKeys)
                        DeleteOwnedFilter(engine.Handle, filterKey, identity);
                    DeleteIfPresent(FwpmSubLayerDeleteByKey0(engine.Handle, ref sublayerKey), SublayerNotFound,
                        "FwpmSubLayerDeleteByKey0");
                    DeleteIfPresent(FwpmProviderDeleteByKey0(engine.Handle, ref providerKey), ProviderNotFound,
                        "FwpmProviderDeleteByKey0");
                    ThrowWfpError(FwpmTransactionCommit0(engine.Handle), "FwpmTransactionCommit0");
                    transactionOpen = false;
                }
            }
            catch (Exception error)
            {
                if (transactionOpen)
                {
                    try { ThrowWfpError(FwpmTransactionAbort0(engine.Handle), "FwpmTransactionAbort0"); }
                    catch (Exception abortError) { removalError = new AggregateException(error, abortError); }
                }
                if (removalError == null) removalError = error;
            }
        }
        catch (Exception error)
        {
            removalError = error;
        }

        try { engine.Dispose(); }
        catch (Exception closeError)
        {
            if (removalError != null) removalError = new AggregateException(removalError, closeError);
            var retryClose = (Action)(() => engine.Dispose());
            if (removalError != null)
                retryClose = WindowsWfpPolicyCleanupException.CombineRetry(retryClose, () => RemovePersistentState(identity));
            throw new WindowsWfpPolicyCleanupException(
                "WFP recovery could not close its management session. Keep the recovery journal and retry cleanup.",
                removalError ?? closeError,
                retryClose);
        }
        if (removalError != null) throw removalError;
    }

    internal void CloseDynamicPermit()
    {
        if (disposed) return;
        if (dynamicEngine == null) return;
        dynamicEngine.Dispose();
        dynamicEngine = null;
    }

    internal void RemovePersistentState()
    {
        if (disposed || !persistentStateInstalled) return;
        RemovePersistentState(Identity);
        persistentStateInstalled = false;
    }

    internal static void ValidateRecoveryIdentity(WindowsWfpPolicyIdentity identity)
    {
        ValidateIdentity(identity);
    }

    internal static void VerifyPersistentState(WindowsWfpPolicyIdentity identity)
    {
        ValidateIdentity(identity);
        using (var engine = WfpSession.Open(Guid.NewGuid(), false, "ClaudeEnv recovery verifier", "Verify persistent WFP policy"))
        {
            var providerKey = identity.ProviderKey;
            IntPtr providerPointer;
            var providerResult = FwpmProviderGetByKey0(engine.Handle, ref providerKey, out providerPointer);
            ThrowWfpError(providerResult, "FwpmProviderGetByKey0");
            try
            {
                var provider = (FwpmProvider0)Marshal.PtrToStructure(providerPointer, typeof(FwpmProvider0));
                if (!ProviderIsOwned(provider, identity.ProviderKey))
                    throw new InvalidDataException("The persistent WFP provider ownership marker is invalid.");
            }
            finally { FwpmFreeMemory0(ref providerPointer); }

            var sublayerKey = identity.SublayerKey;
            IntPtr sublayerPointer;
            var sublayerResult = FwpmSubLayerGetByKey0(engine.Handle, ref sublayerKey, out sublayerPointer);
            ThrowWfpError(sublayerResult, "FwpmSubLayerGetByKey0");
            try
            {
                var sublayer = (FwpmSubLayer0)Marshal.PtrToStructure(sublayerPointer, typeof(FwpmSubLayer0));
                if (sublayer.SublayerKey != identity.SublayerKey || sublayer.ProviderKey == IntPtr.Zero ||
                    (Guid)Marshal.PtrToStructure(sublayer.ProviderKey, typeof(Guid)) != identity.ProviderKey)
                    throw new InvalidDataException("The persistent WFP sublayer ownership is invalid.");
            }
            finally { FwpmFreeMemory0(ref sublayerPointer); }

            foreach (var filterKey in identity.PersistentFilterKeys)
            {
                var lookupKey = filterKey;
                IntPtr filterPointer;
                var filterResult = FwpmFilterGetByKey0(engine.Handle, ref lookupKey, out filterPointer);
                ThrowWfpError(filterResult, "FwpmFilterGetByKey0");
                try
                {
                    var filter = (FwpmFilter0)Marshal.PtrToStructure(filterPointer, typeof(FwpmFilter0));
                    if (filter.FilterKey != lookupKey || (filter.Flags & PersistentObjectFlag) == 0 ||
                        filter.ProviderKey == IntPtr.Zero ||
                        (Guid)Marshal.PtrToStructure(filter.ProviderKey, typeof(Guid)) != identity.ProviderKey ||
                        filter.SublayerKey != identity.SublayerKey)
                        throw new InvalidDataException("A persistent WFP filter does not belong to the recovery identity.");
                }
                finally { FwpmFreeMemory0(ref filterPointer); }
            }
        }
    }

    private static WindowsWfpFilterSpec CreateBlockSpec(Guid runId, Guid providerKey, Guid sublayerKey,
        string appContainerSid, byte filterIndex, Guid layerKey, byte protocol)
    {
        return new WindowsWfpFilterSpec {
            RunId = runId,
            ProviderKey = providerKey,
            SublayerKey = sublayerKey,
            FilterKey = GetFilterKey(runId, filterIndex),
            PackageSid = appContainerSid,
            Permit = false,
            Persistent = true,
            HardAction = true,
            LayerKey = layerKey,
            Protocol = protocol
        };
    }

    private static WindowsWfpPolicyIdentity CreateIdentity(string appContainerSid, int adapterPort, Guid runId,
        IList<WindowsWfpFilterSpec> filters)
    {
        return new WindowsWfpPolicyIdentity {
            RunId = runId,
            ProviderKey = GetProviderKey(runId),
            SublayerKey = GetSublayerKey(runId),
            AppContainerSid = appContainerSid,
            AdapterPort = adapterPort,
            PersistentFilterKeys = filters.Where(filter => filter.Persistent).Select(filter => filter.FilterKey).ToArray(),
            DynamicPermitFilterKey = filters.Single(filter => filter.Permit).FilterKey
        };
    }

    private static void ValidateIdentity(WindowsWfpPolicyIdentity identity)
    {
        if (identity == null) throw new ArgumentNullException("identity");
        var expected = BuildFilterPlan(identity.AppContainerSid, identity.AdapterPort, identity.RunId);
        if (identity.ProviderKey != GetProviderKey(identity.RunId) || identity.SublayerKey != GetSublayerKey(identity.RunId) ||
            identity.DynamicPermitFilterKey != expected.Single(filter => filter.Permit).FilterKey ||
            identity.PersistentFilterKeys == null || identity.PersistentFilterKeys.Length != 4 ||
            !identity.PersistentFilterKeys.OrderBy(key => key).SequenceEqual(
                expected.Where(filter => filter.Persistent).Select(filter => filter.FilterKey).OrderBy(key => key)))
            throw new ArgumentException("The WFP recovery identity is inconsistent with its run identifier.", "identity");
    }

    private static void VerifySublayerOwner(IntPtr engine, WindowsWfpPolicyIdentity identity)
    {
        IntPtr sublayerPointer;
        var sublayerKey = identity.SublayerKey;
        var result = FwpmSubLayerGetByKey0(engine, ref sublayerKey, out sublayerPointer);
        if (result == SublayerNotFound) return;
        ThrowWfpError(result, "FwpmSubLayerGetByKey0");
        try
        {
            var sublayer = (FwpmSubLayer0)Marshal.PtrToStructure(sublayerPointer, typeof(FwpmSubLayer0));
            if (sublayer.SublayerKey != identity.SublayerKey || sublayer.ProviderKey == IntPtr.Zero ||
                (Guid)Marshal.PtrToStructure(sublayer.ProviderKey, typeof(Guid)) != identity.ProviderKey)
                throw new InvalidOperationException("The WFP sublayer belongs to a different provider.");
        }
        finally { FwpmFreeMemory0(ref sublayerPointer); }
    }

    private static void DeleteOwnedFilter(IntPtr engine, Guid filterKey, WindowsWfpPolicyIdentity identity)
    {
        IntPtr filterPointer;
        var result = FwpmFilterGetByKey0(engine, ref filterKey, out filterPointer);
        if (result == FilterNotFound) return;
        ThrowWfpError(result, "FwpmFilterGetByKey0");
        try
        {
            var filter = (FwpmFilter0)Marshal.PtrToStructure(filterPointer, typeof(FwpmFilter0));
            if (filter.FilterKey != filterKey || (filter.Flags & PersistentObjectFlag) == 0 ||
                filter.ProviderKey == IntPtr.Zero ||
                (Guid)Marshal.PtrToStructure(filter.ProviderKey, typeof(Guid)) != identity.ProviderKey ||
                filter.SublayerKey != identity.SublayerKey)
                throw new InvalidOperationException("A WFP filter key is owned by another provider or sublayer.");
        }
        finally { FwpmFreeMemory0(ref filterPointer); }

        DeleteIfPresent(FwpmFilterDeleteByKey0(engine, ref filterKey), FilterNotFound, "FwpmFilterDeleteByKey0");
    }

    private static bool ProviderIsOwned(FwpmProvider0 provider, Guid expectedProviderKey)
    {
        if (provider.ProviderKey != expectedProviderKey || (provider.Flags & PersistentObjectFlag) == 0 ||
            !String.Equals(provider.ServiceName, ServiceName, StringComparison.Ordinal))
            return false;
        if (provider.ProviderData.Size != ProviderMarker.Length || provider.ProviderData.Data == IntPtr.Zero)
            return false;
        var actualMarker = new byte[provider.ProviderData.Size];
        Marshal.Copy(provider.ProviderData.Data, actualMarker, 0, actualMarker.Length);
        return actualMarker.SequenceEqual(ProviderMarker);
    }

    private void InstallPersistentBlocks(IList<WindowsWfpFilterSpec> filters)
    {
        var persistentSessionKey = DeriveKey(Identity.RunId, 0xc1);
        persistentEngine = WfpSession.Open(persistentSessionKey, false, "ClaudeEnv persistent policy", "Persistent AppContainer network blocks");
        persistentStateInstalled = true;
        var transactionOpen = false;
        try
        {
            ThrowWfpError(FwpmTransactionBegin0(persistentEngine.Handle, 0), "FwpmTransactionBegin0");
            transactionOpen = true;
            AddProvider(persistentEngine.Handle, Identity.ProviderKey);
            AddSublayer(persistentEngine.Handle, Identity.ProviderKey, Identity.SublayerKey);
            foreach (var filter in filters) AddFilter(persistentEngine.Handle, filter);
            ThrowWfpError(FwpmTransactionCommit0(persistentEngine.Handle), "FwpmTransactionCommit0");
            transactionOpen = false;
        }
        catch (Exception installError)
        {
            Exception cleanupError = null;
            if (transactionOpen)
            {
                try { ThrowWfpError(FwpmTransactionAbort0(persistentEngine.Handle), "FwpmTransactionAbort0"); }
                catch (Exception error) { cleanupError = error; }
            }
            try
            {
                persistentEngine.Dispose();
                persistentEngine = null;
            }
            catch (Exception error) { if (cleanupError == null) cleanupError = error; }
            if (cleanupError != null)
                throw new AggregateException("WFP filter installation and transaction cleanup both failed.", installError, cleanupError);
            throw;
        }
    }

    private void InstallDynamicPermit(WindowsWfpFilterSpec filter)
    {
        var dynamicSessionKey = DeriveKey(Identity.RunId, 0xc2);
        dynamicEngine = WfpSession.Open(dynamicSessionKey, true, "ClaudeEnv adapter permit", "Exact AppContainer adapter port permit");
        AddFilter(dynamicEngine.Handle, filter);
    }

    private static void AddProvider(IntPtr engine, Guid providerKey)
    {
        var name = Marshal.StringToHGlobalUni("ClaudeEnv protected session");
        var description = Marshal.StringToHGlobalUni("Product-owned AppContainer egress policy");
        var marker = Marshal.AllocHGlobal(ProviderMarker.Length);
        try
        {
            Marshal.Copy(ProviderMarker, 0, marker, ProviderMarker.Length);
            var provider = new FwpmProvider0 {
                ProviderKey = providerKey,
                DisplayData = new FwpmDisplayData0 { Name = name, Description = description },
                Flags = PersistentObjectFlag,
                ProviderData = new FwpByteBlob { Size = (uint)ProviderMarker.Length, Data = marker },
                ServiceName = ServiceName
            };
            ThrowWfpError(FwpmProviderAdd0(engine, ref provider, IntPtr.Zero), "FwpmProviderAdd0");
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(description);
            Marshal.FreeHGlobal(marker);
        }
    }

    private static void AddSublayer(IntPtr engine, Guid providerKey, Guid sublayerKey)
    {
        var name = Marshal.StringToHGlobalUni("ClaudeEnv protected session");
        var description = Marshal.StringToHGlobalUni("Product-owned AppContainer egress policy");
        var providerPointer = AllocateGuid(providerKey);
        try
        {
            var sublayer = new FwpmSubLayer0 {
                SublayerKey = sublayerKey,
                DisplayData = new FwpmDisplayData0 { Name = name, Description = description },
                Flags = PersistentObjectFlag,
                ProviderKey = providerPointer,
                Weight = UInt16.MaxValue
            };
            ThrowWfpError(FwpmSubLayerAdd0(engine, ref sublayer, IntPtr.Zero), "FwpmSubLayerAdd0");
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(description);
            Marshal.FreeHGlobal(providerPointer);
        }
    }

    private static void AddFilter(IntPtr engine, WindowsWfpFilterSpec spec)
    {
        var ownedPointers = new List<IntPtr>();
        var conditionArray = IntPtr.Zero;
        var filterWeight = IntPtr.Zero;
        var name = IntPtr.Zero;
        var description = IntPtr.Zero;
        try
        {
            var conditions = new List<FwpmFilterCondition0> {
                SidCondition(PackageConditionKey, AllocateSid(spec.PackageSid, ownedPointers)),
                UInt8Condition(ProtocolConditionKey, spec.Protocol)
            };
            if (spec.RemoteAddress != 0)
                conditions.Add(V4AddressCondition(RemoteAddressConditionKey, spec.RemoteAddress, UInt32.MaxValue, ownedPointers));
            if (spec.RemotePort != 0)
                conditions.Add(UInt16Condition(RemotePortConditionKey, spec.RemotePort));

            conditionArray = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FwpmFilterCondition0)) * conditions.Count);
            filterWeight = Marshal.AllocHGlobal(sizeof(ulong));
            name = Marshal.StringToHGlobalUni(spec.Permit ? "Permit exact adapter port" : "Block AppContainer TCP or UDP");
            description = Marshal.StringToHGlobalUni("ClaudeEnv protected session " + spec.RunId.ToString("N"));
            var providerPointer = AllocateGuid(spec.ProviderKey);
            ownedPointers.Add(providerPointer);

            for (var index = 0; index < conditions.Count; index++)
                Marshal.StructureToPtr(conditions[index], IntPtr.Add(conditionArray, index * Marshal.SizeOf(typeof(FwpmFilterCondition0))), false);
            Marshal.WriteInt64(filterWeight, spec.Permit ? Int64.MaxValue : 1L);
            var filter = new FwpmFilter0 {
                FilterKey = spec.FilterKey,
                DisplayData = new FwpmDisplayData0 { Name = name, Description = description },
                Flags = GetNativeFilterFlags(spec),
                ProviderKey = providerPointer,
                LayerKey = spec.LayerKey,
                SublayerKey = spec.SublayerKey,
                Weight = new FwpValue0 { Type = FwpUint64, UInt64 = filterWeight },
                NumFilterConditions = (uint)conditions.Count,
                FilterCondition = conditionArray,
                Action = new FwpmAction0 { Type = (spec.Permit ? FwpActionPermit : FwpActionBlock) | FwpActionTerminating }
            };
            ulong filterId;
            ThrowWfpError(FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out filterId), "FwpmFilterAdd0");
        }
        finally
        {
            if (conditionArray != IntPtr.Zero) Marshal.FreeHGlobal(conditionArray);
            if (filterWeight != IntPtr.Zero) Marshal.FreeHGlobal(filterWeight);
            if (name != IntPtr.Zero) Marshal.FreeHGlobal(name);
            if (description != IntPtr.Zero) Marshal.FreeHGlobal(description);
            foreach (var pointer in ownedPointers) Marshal.FreeHGlobal(pointer);
        }
    }

    private static FwpmFilterCondition0 SidCondition(Guid key, IntPtr sid)
    {
        return new FwpmFilterCondition0 {
            FieldKey = key,
            MatchType = FwpMatchEqual,
            ConditionValue = new FwpConditionValue0 { Type = FwpSid, Sid = sid }
        };
    }

    private static FwpmFilterCondition0 UInt8Condition(Guid key, byte value)
    {
        return new FwpmFilterCondition0 {
            FieldKey = key,
            MatchType = FwpMatchEqual,
            ConditionValue = new FwpConditionValue0 { Type = FwpUint8, UInt8 = value }
        };
    }

    private static FwpmFilterCondition0 UInt16Condition(Guid key, ushort value)
    {
        return new FwpmFilterCondition0 {
            FieldKey = key,
            MatchType = FwpMatchEqual,
            ConditionValue = new FwpConditionValue0 { Type = FwpUint16, UInt16 = value }
        };
    }

    private static FwpmFilterCondition0 V4AddressCondition(Guid key, uint address, uint mask, IList<IntPtr> ownedPointers)
    {
        var value = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FwpV4AddressAndMask)));
        ownedPointers.Add(value);
        Marshal.StructureToPtr(new FwpV4AddressAndMask { Address = address, Mask = mask }, value, false);
        return new FwpmFilterCondition0 {
            FieldKey = key,
            MatchType = FwpMatchEqual,
            ConditionValue = new FwpConditionValue0 { Type = FwpV4AddressMask, Pointer = value }
        };
    }

    private static IntPtr AllocateSid(string sidText, IList<IntPtr> ownedPointers)
    {
        var sid = new SecurityIdentifier(sidText);
        var binary = new byte[sid.BinaryLength];
        sid.GetBinaryForm(binary, 0);
        var pointer = Marshal.AllocHGlobal(binary.Length);
        ownedPointers.Add(pointer);
        Marshal.Copy(binary, 0, pointer, binary.Length);
        return pointer;
    }

    private static IntPtr AllocateGuid(Guid key)
    {
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Guid)));
        Marshal.StructureToPtr(key, pointer, false);
        return pointer;
    }

    private static string ValidateAppContainerSid(string appContainerSid)
    {
        if (String.IsNullOrWhiteSpace(appContainerSid))
            throw new ArgumentException("The AppContainer SID is required.", "appContainerSid");
        SecurityIdentifier sid;
        try { sid = new SecurityIdentifier(appContainerSid); }
        catch (ArgumentException) { throw new ArgumentException("The AppContainer SID is malformed.", "appContainerSid"); }
        var components = sid.Value.Split('-');
        var binarySid = new byte[sid.BinaryLength];
        sid.GetBinaryForm(binarySid, 0);
        if (components.Length != 11 || components[0] != "S" || components[1] != "1" ||
            components[2] != "15" || components[3] != "2" || binarySid[1] != 8)
            throw new ArgumentException("The SID is not an AppContainer package SID.", "appContainerSid");
        return sid.Value;
    }

    private static void ValidateAdapterPort(int adapterPort)
    {
        if (adapterPort < 1 || adapterPort > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("adapterPort", "The WFP adapter port must be between 1 and 65535.");
    }

    internal static uint GetNativeFilterFlags(WindowsWfpFilterSpec spec)
    {
        if (spec == null) throw new ArgumentNullException("spec");
        var flags = spec.Persistent ? PersistentObjectFlag : 0u;
        // Plain filter permits are soft by default, while plain blocks are hard by default.
        if (spec.Permit == spec.HardAction) flags |= ClearActionRightFlag;
        return flags;
    }

    internal static void ValidateInteropLayouts()
    {
        if (IntPtr.Size != 8) return;

        if (Marshal.SizeOf(typeof(FwpmFilterCondition0)) != 40 ||
            Marshal.SizeOf(typeof(FwpmFilter0)) != 200 ||
            Marshal.SizeOf(typeof(FwpmProvider0)) != 64 ||
            Marshal.SizeOf(typeof(FwpmSubLayer0)) != 72 ||
            Marshal.SizeOf(typeof(FwpmSession0)) != 72 ||
            Marshal.OffsetOf(typeof(FwpValue0), "UInt64").ToInt64() != 8 ||
            Marshal.OffsetOf(typeof(FwpConditionValue0), "Pointer").ToInt64() != 8 ||
            Marshal.OffsetOf(typeof(FwpmFilterCondition0), "ConditionValue").ToInt64() != 24 ||
            Marshal.OffsetOf(typeof(FwpmFilter0), "Action").ToInt64() != 128 ||
            Marshal.OffsetOf(typeof(FwpmFilter0), "Context").ToInt64() != 152 ||
            Marshal.OffsetOf(typeof(FwpmFilter0), "Reserved").ToInt64() != 168 ||
            Marshal.OffsetOf(typeof(FwpmFilter0), "FilterId").ToInt64() != 176 ||
            Marshal.OffsetOf(typeof(FwpmFilter0), "EffectiveWeight").ToInt64() != 184)
            throw new InvalidOperationException("A WFP native structure has an unexpected x64 layout.");
    }

    private static Guid DeriveKey(Guid runId, byte discriminator)
    {
        if (runId == Guid.Empty) throw new ArgumentException("The WFP run identifier must not be empty.", "runId");
        var bytes = runId.ToByteArray();
        bytes[0] ^= 0x43;
        bytes[1] ^= 0x6c;
        bytes[2] ^= 0x61;
        bytes[3] ^= 0x75;
        bytes[15] ^= discriminator;
        return new Guid(bytes);
    }

    private static void DeleteIfPresent(uint result, uint notFound, string api)
    {
        if (result == notFound) return;
        ThrowWfpError(result, api);
    }

    private static void ThrowWfpError(uint result, string api)
    {
        if (result != 0) throw new InvalidOperationException(api + " failed. Error " + result);
    }

    public void Dispose()
    {
        if (disposed) return;
        Exception failure = null;

        if (dynamicEngine != null)
        {
            try
            {
                dynamicEngine.Dispose();
                dynamicEngine = null;
            }
            catch (Exception error) { failure = error; }
        }

        if (failure == null && persistentStateInstalled)
        {
            try
            {
                RemovePersistentState(Identity);
                persistentStateInstalled = false;
            }
            catch (Exception error) { failure = error; }
        }

        if (persistentEngine != null)
        {
            try
            {
                persistentEngine.Dispose();
                persistentEngine = null;
            }
            catch (Exception error) { if (failure == null) failure = error; }
        }

        if (failure != null)
        {
            var nestedCleanup = failure as WindowsWfpPolicyCleanupException;
            var retryCleanup = nestedCleanup == null
                ? (Action)(() => Dispose())
                : WindowsWfpPolicyCleanupException.CombineRetry(nestedCleanup.RetryCleanup, () => Dispose());
            throw new WindowsWfpPolicyCleanupException(
                "WFP policy cleanup is incomplete. Retry cleanup before deleting the recovery journal or AppContainer profile.",
                failure, retryCleanup);
        }
        disposed = true;
    }

    private sealed class WfpSession : IDisposable
    {
        internal IntPtr Handle { get; private set; }

        private WfpSession(IntPtr handle)
        {
            Handle = handle;
        }

        internal static WfpSession Open(Guid sessionKey, bool dynamic, string name, string description)
        {
            var namePointer = Marshal.StringToHGlobalUni(name);
            var descriptionPointer = Marshal.StringToHGlobalUni(description);
            try
            {
                var session = new FwpmSession0 {
                    SessionKey = sessionKey,
                    DisplayData = new FwpmDisplayData0 { Name = namePointer, Description = descriptionPointer },
                    Flags = dynamic ? DynamicSessionFlag : 0u
                };
                IntPtr handle;
                ThrowWfpError(FwpmEngineOpen0(null, RpcCAuthnWinnt, IntPtr.Zero, ref session, out handle), "FwpmEngineOpen0");
                return new WfpSession(handle);
            }
            finally
            {
                Marshal.FreeHGlobal(namePointer);
                Marshal.FreeHGlobal(descriptionPointer);
            }
        }

        public void Dispose()
        {
            if (Handle == IntPtr.Zero) return;
            var handle = Handle;
            ThrowWfpError(FwpmEngineClose0(handle), "FwpmEngineClose0");
            Handle = IntPtr.Zero;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmDisplayData0 { public IntPtr Name; public IntPtr Description; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpByteBlob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public IntPtr UInt64;
    }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpConditionValue0
    {
        [FieldOffset(0)] public uint Type;
        [FieldOffset(8)] public byte UInt8;
        [FieldOffset(8)] public ushort UInt16;
        [FieldOffset(8)] public IntPtr Pointer;
        [FieldOffset(8)] public IntPtr Sid;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpV4AddressAndMask { public uint Address; public uint Mask; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilterCondition0 { public Guid FieldKey; public uint MatchType; public FwpConditionValue0 ConditionValue; }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmAction0 { public uint Type; public Guid CalloutKey; }
    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FwpmFilterContext0
    {
        [FieldOffset(0)] public ulong RawContext;
        [FieldOffset(0)] public Guid ProviderContextKey;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmFilter0
    {
        public Guid FilterKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public Guid LayerKey;
        public Guid SublayerKey;
        public FwpValue0 Weight;
        public uint NumFilterConditions;
        public IntPtr FilterCondition;
        public FwpmAction0 Action;
        public FwpmFilterContext0 Context;
        public IntPtr Reserved;
        public ulong FilterId;
        public FwpValue0 EffectiveWeight;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmProvider0
    {
        public Guid ProviderKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public FwpByteBlob ProviderData;
        [MarshalAs(UnmanagedType.LPWStr)] public string ServiceName;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FwpmSubLayer0
    {
        public Guid SublayerKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public IntPtr ProviderKey;
        public FwpByteBlob ProviderData;
        public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FwpmSession0
    {
        public Guid SessionKey;
        public FwpmDisplayData0 DisplayData;
        public uint Flags;
        public uint TxnWaitTimeoutInMSec;
        public uint ProcessId;
        public IntPtr Sid;
        [MarshalAs(UnmanagedType.LPWStr)] public string Username;
        [MarshalAs(UnmanagedType.Bool)] public bool KernelMode;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(string serverName, uint authnService, IntPtr authIdentity,
        ref FwpmSession0 session, out IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FwpmProvider0 provider, IntPtr securityDescriptor);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr provider);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FwpmSubLayer0 sublayer, IntPtr securityDescriptor);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr sublayer);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FwpmFilter0 filter, IntPtr securityDescriptor, out ulong id);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterGetByKey0(IntPtr engineHandle, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr pointer);
}

internal sealed class WindowsWfpFilterSpec
{
    internal Guid RunId { get; set; }
    internal Guid ProviderKey { get; set; }
    internal Guid SublayerKey { get; set; }
    internal Guid FilterKey { get; set; }
    internal string PackageSid { get; set; }
    internal bool Permit { get; set; }
    internal bool Persistent { get; set; }
    internal bool HardAction { get; set; }
    internal Guid LayerKey { get; set; }
    internal byte Protocol { get; set; }
    internal uint RemoteAddress { get; set; }
    internal ushort RemotePort { get; set; }
}

[Serializable]
internal sealed class WindowsWfpPolicyIdentity
{
    public Guid RunId { get; set; }
    public Guid ProviderKey { get; set; }
    public Guid SublayerKey { get; set; }
    public string AppContainerSid { get; set; }
    public int AdapterPort { get; set; }
    public Guid[] PersistentFilterKeys { get; set; }
    public Guid DynamicPermitFilterKey { get; set; }
}

internal sealed class WindowsWfpPolicyCleanupException : Exception
{
    private readonly Action retryCleanup;

    internal WindowsWfpPolicyCleanupException(string message, Exception inner, Action retryCleanup)
        : base(message, inner)
    {
        if (retryCleanup == null) throw new ArgumentNullException("retryCleanup");
        this.retryCleanup = retryCleanup;
    }

    internal void RetryCleanup()
    {
        retryCleanup();
    }

    internal static Action CombineRetry(Action closeSession, Action retryPolicyRemoval)
    {
        if (closeSession == null) throw new ArgumentNullException("closeSession");
        if (retryPolicyRemoval == null) throw new ArgumentNullException("retryPolicyRemoval");
        return () => {
            closeSession();
            retryPolicyRemoval();
        };
    }
}
