using System;
using System.IO;

internal static class ProtectedClaudeLauncher
{
    internal static IClaudeProcessLease Start(string executable, string workingDirectory,
        string claudeConfigDirectory, int relayPort, Action<Action> authorizeResume)
    {
        return Start(executable, workingDirectory, claudeConfigDirectory, relayPort, authorizeResume,
            (path, folder, config, port, resume) => ProtectionHostClient.Start(path, folder, config, port, resume));
    }

    internal static IClaudeProcessLease Start(string executable, string workingDirectory,
        string claudeConfigDirectory, int relayPort, Action<Action> authorizeResume,
        Func<string, string, string, int, Action<Action>, IClaudeProcessLease> launcher)
    {
        if (String.IsNullOrWhiteSpace(executable) || !Path.IsPathRooted(executable) ||
            !String.Equals(Path.GetFileName(executable), "claude.exe", StringComparison.OrdinalIgnoreCase) ||
            executable.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("Claude Code 的可执行文件路径无效。", "executable");
        if (String.IsNullOrWhiteSpace(workingDirectory) || !Path.IsPathRooted(workingDirectory) ||
            workingDirectory.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("Claude Code 工作目录无效。", "workingDirectory");
        if (String.IsNullOrWhiteSpace(claudeConfigDirectory) || !Path.IsPathRooted(claudeConfigDirectory) ||
            claudeConfigDirectory.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new ArgumentException("Claude Code 配置目录无效。", "claudeConfigDirectory");
        if (relayPort < 1 || relayPort > UInt16.MaxValue)
            throw new ArgumentOutOfRangeException("relayPort");
        if (authorizeResume == null) throw new ArgumentNullException("authorizeResume");
        if (launcher == null) throw new ArgumentNullException("launcher");

        return launcher(Path.GetFullPath(executable), Path.GetFullPath(workingDirectory),
            Path.GetFullPath(claudeConfigDirectory), relayPort, authorizeResume);
    }
}
