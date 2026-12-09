using System;
using System.IO;
using System.Threading.Tasks;

internal sealed class ManagedClaudeSession : IDisposable
{
    internal const string Completed = "Claude Code 会话已结束";
    private readonly object sync = new object();
    private readonly GuardedSession route;
    private readonly ManagedProcessJob claude;
    private string status;

    internal string Status { get { lock (sync) return status; } }
    internal string Exit { get { return route.Exit; } }
    internal int ProxyPort { get { return route.Port; } }

    private ManagedClaudeSession(GuardedSession route, ManagedProcessJob claude)
    {
        this.route = route;
        this.claude = claude;
    }

    internal static ManagedClaudeSession Start(GuardedSession route, Func<int, Action<Action>, ManagedProcessJob> launch)
    {
        ManagedProcessJob claude = null;
        try
        {
            if (route.Failure != null) throw new IOException(route.Failure);
            claude = launch(route.Port, route.ResumeProtectedProcess);
            if (route.Failure != null) throw new IOException(route.Failure);
            var session = new ManagedClaudeSession(route, claude);
            Task.Run((Func<Task>)session.Monitor);
            return session;
        }
        catch
        {
            try { if (claude != null) claude.Dispose(); }
            finally { route.Dispose(); }
            throw;
        }
    }

    private async Task Monitor()
    {
        try
        {
            while (true)
            {
                await Task.WhenAny(route.Tripped, Task.Delay(150)).ConfigureAwait(false);
                var failure = route.Failure;
                if (failure != null) { Stop(failure); return; }
                lock (sync)
                {
                    if (status != null) return;
                    if (!claude.Process.HasExited) continue;
                }
                Stop(Completed);
                return;
            }
        }
        catch (Exception) { Stop("无法确认 Claude Code 会话状态"); }
    }

    private void Stop(string reason)
    {
        lock (sync)
        {
            if (status != null) return;
            if (reason == Completed) reason = route.Failure ?? reason;
            try
            {
                try { claude.Dispose(); }
                finally { route.Dispose(); }
            }
            finally { status = reason; }
        }
    }

    public void Dispose() { Stop("保护已停止"); }
}
