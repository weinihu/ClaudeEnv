using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

internal sealed class ProtectionBrokerMessage
{
    internal string Command { get; private set; }
    internal string RunToken { get; private set; }
    internal string AppContainerSid { get; private set; }
    internal string AdapterPath { get; private set; }
    internal string ClaudePath { get; private set; }
    internal string WorkingDirectory { get; private set; }
    internal string ClaudeConfigDirectory { get; private set; }
    internal int AdapterPort { get; private set; }
    internal int RelayPort { get; private set; }
    internal int AdapterProcessId { get; private set; }
    internal int ClaudeProcessId { get; private set; }
    internal string[] PolicyIds { get; private set; }

    private ProtectionBrokerMessage(string command, IDictionary<string, object> fields)
    {
        Command = command;
        RunToken = StringValue(fields, "runToken");
        AppContainerSid = StringValue(fields, "appContainerSid");
        AdapterPath = StringValue(fields, "adapterPath");
        ClaudePath = StringValue(fields, "claudePath");
        WorkingDirectory = StringValue(fields, "workingDirectory");
        ClaudeConfigDirectory = StringValue(fields, "claudeConfigDirectory");
        AdapterPort = IntegerValue(fields, "adapterPort");
        RelayPort = IntegerValue(fields, "relayPort");
        AdapterProcessId = IntegerValue(fields, "adapterProcessId");
        ClaudeProcessId = IntegerValue(fields, "claudeProcessId");
        object ids;
        PolicyIds = fields.TryGetValue("policyIds", out ids) && ids is object[]
            ? Array.ConvertAll((object[])ids, value => value as string) : new string[0];
    }

    internal static string CreateStart(byte[] runToken, string appContainerSid, string adapterPath,
        string claudePath, string workingDirectory, string claudeConfigDirectory, int adapterPort,
        int relayPort, string[] policyIds)
    {
        return Serialize(new {
            command = "Start", runToken = Convert.ToBase64String(runToken), appContainerSid = appContainerSid,
            adapterPath = adapterPath, claudePath = claudePath, workingDirectory = workingDirectory,
            claudeConfigDirectory = claudeConfigDirectory, adapterPort = adapterPort, relayPort = relayPort,
            policyIds = policyIds
        });
    }

    internal static string CreateCommand(string command, byte[] runToken)
    {
        if (command != "Resume" && command != "Heartbeat" && command != "Stop")
            throw new ArgumentException("The broker command is invalid.", "command");
        return Serialize(new { command = command, runToken = Convert.ToBase64String(runToken) });
    }

    internal static string CreatePrepared(byte[] runToken, string appContainerSid, int adapterProcessId,
        int claudeProcessId, int adapterPort, string[] policyIds)
    {
        return Serialize(new {
            command = "Prepared", runToken = Convert.ToBase64String(runToken), appContainerSid = appContainerSid,
            adapterProcessId = adapterProcessId, claudeProcessId = claudeProcessId,
            adapterPort = adapterPort, policyIds = policyIds
        });
    }

    internal static string CreateRunning(byte[] runToken, int claudeProcessId)
    {
        return Serialize(new { command = "Running", runToken = Convert.ToBase64String(runToken), claudeProcessId = claudeProcessId });
    }

    internal static ProtectionBrokerMessage Parse(string json)
    {
        if (String.IsNullOrEmpty(json) || json.Length > ProtectedHostProtocol.MaximumMessageLength)
            throw new InvalidDataException("The broker control message is invalid.");
        Dictionary<string, object> fields;
        try { fields = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(json); }
        catch (Exception error)
        {
            if (!(error is ArgumentException) && !(error is InvalidOperationException)) throw;
            throw new InvalidDataException("The broker control message is invalid.", error);
        }
        if (fields == null || !fields.ContainsKey("command")) throw new InvalidDataException("The broker control message is invalid.");
        var command = StringValue(fields, "command");
        var required = new HashSet<string>(StringComparer.Ordinal) { "command", "runToken" };
        if (command == "Start")
            foreach (var key in new[] { "appContainerSid", "adapterPath", "claudePath", "workingDirectory", "claudeConfigDirectory", "adapterPort", "relayPort", "policyIds" }) required.Add(key);
        else if (command == "Prepared")
            foreach (var key in new[] { "appContainerSid", "adapterProcessId", "claudeProcessId", "adapterPort", "policyIds" }) required.Add(key);
        else if (command == "Running") required.Add("claudeProcessId");
        else if (command != "Resume" && command != "Heartbeat" && command != "Stop") throw new InvalidDataException("The broker control command is unknown.");
        if (fields.Count != required.Count) throw new InvalidDataException("The broker control message has unexpected fields.");
        foreach (var key in required) if (!fields.ContainsKey(key)) throw new InvalidDataException("The broker control message is incomplete.");

        var message = new ProtectionBrokerMessage(command, fields);
        ValidateToken(message.RunToken);
        if (command == "Start")
        {
            ValidateSid(message.AppContainerSid);
            ValidatePath(message.AdapterPath);
            ValidatePath(message.ClaudePath);
            ValidatePath(message.WorkingDirectory);
            ValidatePath(message.ClaudeConfigDirectory);
            ValidatePort(message.AdapterPort);
            ValidatePort(message.RelayPort);
            ValidatePolicyIds(message.PolicyIds);
        }
        else if (command == "Prepared")
        {
            ValidateSid(message.AppContainerSid);
            if (message.AdapterProcessId < 1 || message.ClaudeProcessId < 1) throw new InvalidDataException("The broker process identifiers are invalid.");
            ValidatePort(message.AdapterPort);
            ValidatePolicyIds(message.PolicyIds);
        }
        else if (command == "Running" && message.ClaudeProcessId < 1) throw new InvalidDataException("The broker Claude process identifier is invalid.");
        return message;
    }

    private static string Serialize(object value)
    {
        var json = new JavaScriptSerializer().Serialize(value);
        Parse(json);
        return json;
    }

    private static string StringValue(IDictionary<string, object> fields, string key)
    {
        object value;
        var text = fields.TryGetValue(key, out value) ? value as string : null;
        if (String.IsNullOrWhiteSpace(text)) throw new InvalidDataException("The broker control message is invalid.");
        return text;
    }

    private static int IntegerValue(IDictionary<string, object> fields, string key)
    {
        object value;
        if (!fields.TryGetValue(key, out value) || !(value is int)) throw new InvalidDataException("The broker control message is invalid.");
        return (int)value;
    }

    private static void ValidateToken(string text)
    {
        byte[] token;
        try { token = Convert.FromBase64String(text); } catch (FormatException) { throw new InvalidDataException("The broker control token is invalid."); }
        if (token.Length != ProtectionPipeAuthenticator.RunTokenLength) throw new InvalidDataException("The broker control token is invalid.");
    }

    private static void ValidateSid(string text)
    {
        try
        {
            var sid = new System.Security.Principal.SecurityIdentifier(text);
            if (!sid.Value.StartsWith("S-1-15-2-", StringComparison.Ordinal) || !String.Equals(sid.Value, text, StringComparison.Ordinal)) throw new InvalidDataException("The broker AppContainer SID is invalid.");
        }
        catch (ArgumentException) { throw new InvalidDataException("The broker AppContainer SID is invalid."); }
    }

    private static void ValidatePath(string text)
    {
        if (String.IsNullOrWhiteSpace(text) || !Path.IsPathRooted(text) || text.IndexOfAny(new[] { '\0', '"', '<', '>', '|', '*', '?' }) >= 0)
            throw new InvalidDataException("The broker path is invalid.");
    }

    private static void ValidatePort(int port)
    {
        if (port < 1 || port > UInt16.MaxValue) throw new InvalidDataException("The broker port is invalid.");
    }

    private static void ValidatePolicyIds(string[] ids)
    {
        if (ids == null || ids.Length == 0) throw new InvalidDataException("The broker policy identifiers are invalid.");
        foreach (var id in ids)
        {
            Guid value;
            if (!Guid.TryParseExact(id, "D", out value) || !String.Equals(value.ToString("D"), id, StringComparison.Ordinal)) throw new InvalidDataException("The broker policy identifiers are invalid.");
        }
    }
}
