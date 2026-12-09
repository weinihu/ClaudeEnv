using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

internal sealed class ProxyEnvironmentValue
{
    public bool Exists { get; set; }
    public string Value { get; set; }
    public int Kind { get; set; }

    internal ProxyEnvironmentValue Copy()
    {
        return new ProxyEnvironmentValue { Exists = Exists, Value = Value, Kind = Kind };
    }

    internal bool SameAs(ProxyEnvironmentValue other)
    {
        return other != null && Exists == other.Exists && (!Exists ||
            (String.Equals(Value, other.Value, StringComparison.Ordinal) && Kind == other.Kind));
    }

    internal static ProxyEnvironmentValue Missing()
    {
        return new ProxyEnvironmentValue();
    }

    internal static ProxyEnvironmentValue StringValue(string value, int kind = (int)RegistryValueKind.String)
    {
        return new ProxyEnvironmentValue
        {
            Exists = true,
            Value = value,
            Kind = kind
        };
    }
}

internal sealed class ClaudeProxyEnvironmentState
{
    public ProxyEnvironmentValue OriginalHttpProxy { get; set; }
    public ProxyEnvironmentValue OriginalHttpsProxy { get; set; }
    public ProxyEnvironmentValue OriginalNoProxy { get; set; }
    public ProxyEnvironmentValue AppliedHttpProxy { get; set; }
    public ProxyEnvironmentValue AppliedHttpsProxy { get; set; }
    public ProxyEnvironmentValue AppliedNoProxy { get; set; }
    public int MixedPort { get; set; }
}

internal sealed class ClaudeProxyEnvironmentRestoreResult
{
    internal int RestoredCount { get; set; }
    internal int PreservedCount { get; set; }
}

internal interface IUserProxyEnvironmentStore
{
    ProxyEnvironmentValue Read(string name);
    void Write(string name, ProxyEnvironmentValue value);
    void Broadcast();
}

internal static class ClaudeProxyEnvironment
{
    internal const string HttpProxy = "HTTP_PROXY";
    internal const string HttpsProxy = "HTTPS_PROXY";
    internal const string NoProxy = "NO_PROXY";
    private static readonly string[] Names = { HttpProxy, HttpsProxy, NoProxy };

    internal static string ProxyUrl(int mixedPort)
    {
        if (mixedPort < 1 || mixedPort > 65535) throw new ArgumentOutOfRangeException("mixedPort");
        return "http://127.0.0.1:" + mixedPort;
    }

    internal static bool IsApplied(ClaudeProxyEnvironmentState state, IUserProxyEnvironmentStore store)
    {
        if (state == null || store == null) return false;
        return store.Read(HttpProxy).SameAs(state.AppliedHttpProxy) &&
            store.Read(HttpsProxy).SameAs(state.AppliedHttpsProxy) &&
            store.Read(NoProxy).SameAs(state.AppliedNoProxy);
    }

    internal static ClaudeProxyEnvironmentState Apply(ClaudeProxyEnvironmentState previous, int mixedPort,
        IUserProxyEnvironmentStore store, Action<ClaudeProxyEnvironmentState> persist)
    {
        if (store == null) throw new ArgumentNullException("store");
        if (persist == null) throw new ArgumentNullException("persist");
        var proxyUrl = ProxyUrl(mixedPort);
        var before = ReadAll(store);
        var originalHttp = previous == null ? before[HttpProxy].Copy() : CopyOrMissing(previous.OriginalHttpProxy);
        var originalHttps = previous == null ? before[HttpsProxy].Copy() : CopyOrMissing(previous.OriginalHttpsProxy);
        var originalNoProxy = previous == null ? before[NoProxy].Copy() : CopyOrMissing(previous.OriginalNoProxy);
        var noProxyBase = originalNoProxy.Exists ? originalNoProxy.Value : "";
        var next = new ClaudeProxyEnvironmentState
        {
            OriginalHttpProxy = originalHttp,
            OriginalHttpsProxy = originalHttps,
            OriginalNoProxy = originalNoProxy,
            AppliedHttpProxy = ProxyEnvironmentValue.StringValue(proxyUrl),
            AppliedHttpsProxy = ProxyEnvironmentValue.StringValue(proxyUrl),
            AppliedNoProxy = ProxyEnvironmentValue.StringValue(WithLoopbackBypass(noProxyBase),
                originalNoProxy.Exists ? originalNoProxy.Kind : (int)RegistryValueKind.String),
            MixedPort = mixedPort
        };

        persist(next);
        try
        {
            store.Write(HttpProxy, next.AppliedHttpProxy);
            store.Write(HttpsProxy, next.AppliedHttpsProxy);
            store.Write(NoProxy, next.AppliedNoProxy);
            store.Broadcast();
            return next;
        }
        catch (Exception error)
        {
            RollBack(store, before, error);
            store.Broadcast();
            persist(previous);
            throw new IOException("Claude Code 代理环境设置失败，已恢复刚才的环境变量。", error);
        }
    }

    internal static ClaudeProxyEnvironmentRestoreResult Restore(ClaudeProxyEnvironmentState state,
        IUserProxyEnvironmentStore store, Action<ClaudeProxyEnvironmentState> persist)
    {
        if (store == null) throw new ArgumentNullException("store");
        if (persist == null) throw new ArgumentNullException("persist");
        if (state == null) return new ClaudeProxyEnvironmentRestoreResult();

        var before = ReadAll(store);
        var originals = Originals(state);
        var applied = Applied(state);
        var restored = 0;
        var preserved = 0;
        var targets = new Dictionary<string, ProxyEnvironmentValue>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in Names)
        {
            if (before[name].SameAs(applied[name]))
            {
                targets[name] = originals[name];
                if (!before[name].SameAs(originals[name])) restored++;
            }
            else if (before[name].SameAs(originals[name]))
            {
                targets[name] = before[name];
            }
            else
            {
                targets[name] = before[name];
                preserved++;
            }
        }

        try
        {
            foreach (var name in Names)
                if (!before[name].SameAs(targets[name])) store.Write(name, targets[name]);
            if (restored > 0) store.Broadcast();
            persist(null);
            return new ClaudeProxyEnvironmentRestoreResult { RestoredCount = restored, PreservedCount = preserved };
        }
        catch (Exception error)
        {
            RollBack(store, before, error);
            store.Broadcast();
            throw new IOException("Claude Code 环境恢复失败，原环境状态仍保留。", error);
        }
    }

    internal static string WithLoopbackBypass(string existing)
    {
        var values = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var value in (existing ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(item => item.Trim()).Where(item => item.Length > 0))
        {
            if (seen.Add(value)) values.Add(value);
        }
        foreach (var loopback in new[] { "localhost", "127.0.0.1", "::1" })
            if (seen.Add(loopback)) values.Add(loopback);
        return String.Join(",", values);
    }

    private static Dictionary<string, ProxyEnvironmentValue> ReadAll(IUserProxyEnvironmentStore store)
    {
        return Names.ToDictionary(name => name, name => CopyOrMissing(store.Read(name)), StringComparer.OrdinalIgnoreCase);
    }

    private static Dictionary<string, ProxyEnvironmentValue> Originals(ClaudeProxyEnvironmentState state)
    {
        return new Dictionary<string, ProxyEnvironmentValue>(StringComparer.OrdinalIgnoreCase)
        {
            { HttpProxy, CopyOrMissing(state.OriginalHttpProxy) },
            { HttpsProxy, CopyOrMissing(state.OriginalHttpsProxy) },
            { NoProxy, CopyOrMissing(state.OriginalNoProxy) }
        };
    }

    private static Dictionary<string, ProxyEnvironmentValue> Applied(ClaudeProxyEnvironmentState state)
    {
        return new Dictionary<string, ProxyEnvironmentValue>(StringComparer.OrdinalIgnoreCase)
        {
            { HttpProxy, CopyOrMissing(state.AppliedHttpProxy) },
            { HttpsProxy, CopyOrMissing(state.AppliedHttpsProxy) },
            { NoProxy, CopyOrMissing(state.AppliedNoProxy) }
        };
    }

    private static ProxyEnvironmentValue CopyOrMissing(ProxyEnvironmentValue value)
    {
        return value == null ? ProxyEnvironmentValue.Missing() : value.Copy();
    }

    private static void RollBack(IUserProxyEnvironmentStore store,
        IDictionary<string, ProxyEnvironmentValue> before, Exception cause)
    {
        try
        {
            foreach (var name in Names) store.Write(name, before[name]);
        }
        catch (Exception rollbackError)
        {
            throw new AggregateException("无法完整恢复部分写入的 Claude Code 环境变量。", cause, rollbackError);
        }
    }
}

internal sealed class RegistryUserProxyEnvironmentStore : IUserProxyEnvironmentStore
{
    private const string DefaultEnvironmentPath = @"Environment";
    private const uint WmSettingChange = 0x001A;
    private const uint SmtoAbortIfHung = 0x0002;
    private readonly string environmentPath;
    private readonly bool broadcastChanges;

    internal RegistryUserProxyEnvironmentStore() : this(DefaultEnvironmentPath, true) { }

    internal RegistryUserProxyEnvironmentStore(string environmentPath, bool broadcastChanges)
    {
        if (String.IsNullOrWhiteSpace(environmentPath)) throw new ArgumentException("注册表路径不能为空。", "environmentPath");
        this.environmentPath = environmentPath;
        this.broadcastChanges = broadcastChanges;
    }

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, IntPtr wParam, string lParam,
        uint flags, uint timeout, out IntPtr result);

    public ProxyEnvironmentValue Read(string name)
    {
        using (var key = Registry.CurrentUser.OpenSubKey(environmentPath, false))
        {
            if (key == null) return ProxyEnvironmentValue.Missing();
            var actualName = key.GetValueNames().FirstOrDefault(value =>
                String.Equals(value, name, StringComparison.OrdinalIgnoreCase));
            if (actualName == null) return ProxyEnvironmentValue.Missing();
            var kind = key.GetValueKind(actualName);
            if (kind != RegistryValueKind.String && kind != RegistryValueKind.ExpandString)
                throw new InvalidOperationException("现有 " + name + " 不是可安全恢复的字符串环境变量。");
            return new ProxyEnvironmentValue
            {
                Exists = true,
                Value = Convert.ToString(key.GetValue(actualName, null, RegistryValueOptions.DoNotExpandEnvironmentNames)),
                Kind = (int)kind
            };
        }
    }

    public void Write(string name, ProxyEnvironmentValue value)
    {
        if (value == null) throw new ArgumentNullException("value");
        if (!value.Exists)
        {
            using (var existing = Registry.CurrentUser.OpenSubKey(environmentPath, true))
                if (existing != null) existing.DeleteValue(name, false);
            return;
        }

        var kind = (RegistryValueKind)value.Kind;
        if (kind != RegistryValueKind.String && kind != RegistryValueKind.ExpandString)
            throw new InvalidOperationException("不支持恢复 " + name + " 的注册表值类型。");
        using (var key = Registry.CurrentUser.CreateSubKey(environmentPath, true))
        {
            if (key == null) throw new InvalidOperationException("无法打开当前用户环境变量注册表项。");
            key.SetValue(name, value.Value ?? "", kind);
        }
    }

    public void Broadcast()
    {
        if (!broadcastChanges) return;
        IntPtr result;
        SendMessageTimeout(new IntPtr(0xffff), WmSettingChange, IntPtr.Zero, "Environment",
            SmtoAbortIfHung, 5000, out result);
    }
}
