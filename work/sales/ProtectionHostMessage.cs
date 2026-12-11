using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

internal sealed class ProtectionHostMessage
{
    private static readonly Regex AbsoluteWindowsPath = new Regex(
        @"\A(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/]+[\\/][^\\/]+(?:[\\/]|\z))");
    private static readonly char[] InvalidPathCharacters = { '"', '<', '>', '|', '*', '?' };

    internal string Command { get; private set; }
    internal string RunToken { get; private set; }
    internal string PipeName { get; private set; }
    internal string ErrorCode { get; private set; }
    internal string Message { get; private set; }
    internal string AppContainerSid { get; private set; }
    internal string Executable { get; private set; }
    internal string WorkingDirectory { get; private set; }
    internal string ClaudeConfigDirectory { get; private set; }
    internal int AdapterProcessId { get; private set; }
    internal int ClaudeProcessId { get; private set; }
    internal int AdapterPort { get; private set; }
    internal int RelayPort { get; private set; }
    internal string[] PolicyIds { get; private set; }

    private ProtectionHostMessage(string command, Dictionary<string, object> fields)
    {
        Command = command;
        RunToken = fields.ContainsKey("runToken") ? (string)fields["runToken"] : null;
        PipeName = fields.ContainsKey("pipeName") ? (string)fields["pipeName"] : null;
        ErrorCode = fields.ContainsKey("code") ? (string)fields["code"] : null;
        Message = fields.ContainsKey("message") ? (string)fields["message"] : null;
        AppContainerSid = fields.ContainsKey("appContainerSid") ? (string)fields["appContainerSid"] : null;
        Executable = fields.ContainsKey("executable") ? (string)fields["executable"] : null;
        WorkingDirectory = fields.ContainsKey("workingDirectory") ? (string)fields["workingDirectory"] : null;
        ClaudeConfigDirectory = fields.ContainsKey("claudeConfigDirectory") ? (string)fields["claudeConfigDirectory"] : null;
        AdapterProcessId = ReadInteger(fields, "adapterProcessId");
        ClaudeProcessId = ReadInteger(fields, "claudeProcessId");
        AdapterPort = ReadInteger(fields, "adapterPort");
        RelayPort = ReadInteger(fields, "relayPort");
        PolicyIds = fields.ContainsKey("policyIds") ? ((List<string>)fields["policyIds"]).ToArray() : new string[0];
    }

    internal static ProtectionHostMessage Read(Stream stream)
    {
        var json = ProtectedHostProtocol.ReadMessage(stream);
        return json == null ? null : Parse(json);
    }

    internal static void Write(Stream stream, string json)
    {
        Parse(json);
        ProtectedHostProtocol.WriteMessage(stream, json);
    }

    internal static ProtectionHostMessage Parse(string json)
    {
        if (String.IsNullOrEmpty(json) || json.Length > ProtectedHostProtocol.MaximumMessageLength)
            throw InvalidMessage();

        var fields = new JsonReader(json).ReadFields();
        var command = RequireString(fields, "command");
        ValidateRunToken(RequireString(fields, "runToken"));

        int expectedFieldCount;
        switch (command)
        {
            case "OpenSession":
                expectedFieldCount = 2;
                break;
            case "SessionReady":
                expectedFieldCount = 3;
                var pipeName = RequireString(fields, "pipeName");
                if (!Regex.IsMatch(pipeName, @"\AClaudeEnv-UI-[0-9a-f]{64}\z"))
                    throw InvalidMessage();
                break;
            case "Error":
                expectedFieldCount = 4;
                var errorCode = RequireString(fields, "code");
                if (!Regex.IsMatch(errorCode, @"\A[A-Z0-9_]{1,64}\z")) throw InvalidMessage();
                RequireString(fields, "message");
                break;
            case "Start":
                expectedFieldCount = 6;
                ValidatePath(RequireString(fields, "executable"));
                ValidatePath(RequireString(fields, "workingDirectory"));
                ValidatePath(RequireString(fields, "claudeConfigDirectory"));
                RequireInteger(fields, "relayPort", UInt16.MaxValue);
                break;
            case "Prepared":
                expectedFieldCount = 7;
                ValidateSid(RequireString(fields, "appContainerSid"));
                RequireInteger(fields, "adapterProcessId", Int32.MaxValue);
                RequireInteger(fields, "claudeProcessId", Int32.MaxValue);
                RequireInteger(fields, "adapterPort", UInt16.MaxValue);
                ValidatePolicyIds(fields);
                break;
            case "Running":
                expectedFieldCount = 3;
                RequireInteger(fields, "claudeProcessId", Int32.MaxValue);
                break;
            case "Resume":
            case "Heartbeat":
            case "Stop":
                expectedFieldCount = 2;
                break;
            default:
                throw InvalidMessage();
        }

        if (fields.Count != expectedFieldCount) throw InvalidMessage();
        return new ProtectionHostMessage(command, fields);
    }

    private static int ReadInteger(Dictionary<string, object> fields, string key)
    {
        object value;
        return fields.TryGetValue(key, out value) && value is int ? (int)value : 0;
    }

    internal static string CreateOpenSession(byte[] runToken)
    {
        if (runToken == null || runToken.Length != ProtectionPipeAuthenticator.RunTokenLength)
            throw new ArgumentException("The run token must contain 32 bytes.", "runToken");
        return new JavaScriptSerializer().Serialize(new {
            command = "OpenSession", runToken = Convert.ToBase64String(runToken)
        });
    }

    internal static string CreateSessionReady(string pipeName, byte[] runToken)
    {
        if (pipeName == null || !Regex.IsMatch(pipeName, @"\AClaudeEnv-UI-[0-9a-f]{64}\z"))
            throw new ArgumentException("The UI session pipe name is invalid.", "pipeName");
        if (runToken == null || runToken.Length != ProtectionPipeAuthenticator.RunTokenLength)
            throw new ArgumentException("The run token must contain 32 bytes.", "runToken");
        return new JavaScriptSerializer().Serialize(new {
            command = "SessionReady", runToken = Convert.ToBase64String(runToken), pipeName = pipeName
        });
    }

    internal static string CreateStart(byte[] runToken, string executable, string workingDirectory,
        string claudeConfigDirectory, int relayPort)
    {
        if (runToken == null || runToken.Length != ProtectionPipeAuthenticator.RunTokenLength)
            throw new ArgumentException("The run token must contain 32 bytes.", "runToken");
        var message = new {
            command = "Start", runToken = Convert.ToBase64String(runToken), executable = executable,
            workingDirectory = workingDirectory, claudeConfigDirectory = claudeConfigDirectory, relayPort = relayPort
        };
        var json = new JavaScriptSerializer().Serialize(message);
        Parse(json);
        return json;
    }

    internal static string CreateError(byte[] runToken, string code, string message)
    {
        if (runToken == null || runToken.Length != ProtectionPipeAuthenticator.RunTokenLength)
            throw new ArgumentException("The run token must contain 32 bytes.", "runToken");
        var json = new JavaScriptSerializer().Serialize(new {
            command = "Error", runToken = Convert.ToBase64String(runToken), code = code, message = message
        });
        Parse(json);
        return json;
    }

    internal static string CreatePrepared(byte[] runToken, string appContainerSid, int adapterProcessId,
        int claudeProcessId, int adapterPort, string[] policyIds)
    {
        var json = new JavaScriptSerializer().Serialize(new {
            command = "Prepared", runToken = Convert.ToBase64String(runToken), appContainerSid = appContainerSid,
            adapterProcessId = adapterProcessId, claudeProcessId = claudeProcessId,
            adapterPort = adapterPort, policyIds = policyIds
        });
        Parse(json);
        return json;
    }

    internal static string CreateRunning(byte[] runToken, int claudeProcessId)
    {
        var json = new JavaScriptSerializer().Serialize(new {
            command = "Running", runToken = Convert.ToBase64String(runToken), claudeProcessId = claudeProcessId
        });
        Parse(json);
        return json;
    }

    internal static string CreateCommand(string command, byte[] runToken)
    {
        if (command != "Resume" && command != "Heartbeat" && command != "Stop")
            throw new ArgumentException("The protected host command is invalid.", "command");
        var json = new JavaScriptSerializer().Serialize(new { command = command, runToken = Convert.ToBase64String(runToken) });
        Parse(json);
        return json;
    }

    private static string RequireString(Dictionary<string, object> fields, string key)
    {
        object value;
        if (!fields.TryGetValue(key, out value)) throw InvalidMessage();
        var text = value as string;
        if (String.IsNullOrWhiteSpace(text)) throw InvalidMessage();
        return text;
    }

    private static void RequireInteger(Dictionary<string, object> fields, string key, int maximum)
    {
        object value;
        if (!fields.TryGetValue(key, out value) || !(value is int) || (int)value < 1 || (int)value > maximum)
            throw InvalidMessage();
    }

    private static void ValidateRunToken(string text)
    {
        byte[] token;
        try { token = Convert.FromBase64String(text); }
        catch (FormatException) { throw InvalidMessage(); }
        if (token.Length != ProtectionPipeAuthenticator.RunTokenLength ||
            !String.Equals(Convert.ToBase64String(token), text, StringComparison.Ordinal))
            throw InvalidMessage();
    }

    private static void ValidateSid(string text)
    {
        // SecurityIdentifier accepts SDDL aliases and the native parser stops at a NUL.
        if (!text.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || text.IndexOf('\0') >= 0)
            throw InvalidMessage();
        try { new SecurityIdentifier(text); }
        catch (ArgumentException) { throw InvalidMessage(); }
    }

    private static void ValidatePath(string path)
    {
        if (!AbsoluteWindowsPath.IsMatch(path) || path.IndexOfAny(InvalidPathCharacters) >= 0 ||
            path.IndexOf(':', path[1] == ':' ? 2 : 0) >= 0)
            throw InvalidMessage();
        try { Path.GetFullPath(path); }
        catch (ArgumentException) { throw InvalidMessage(); }
        catch (NotSupportedException) { throw InvalidMessage(); }
        catch (PathTooLongException) { throw InvalidMessage(); }
        catch (System.Security.SecurityException) { throw InvalidMessage(); }
    }

    private static void ValidatePolicyIds(Dictionary<string, object> fields)
    {
        object value;
        if (!fields.TryGetValue("policyIds", out value)) throw InvalidMessage();
        var ids = value as List<string>;
        if (ids == null || ids.Count == 0) throw InvalidMessage();
        foreach (var id in ids)
        {
            Guid parsed;
            if (!Guid.TryParseExact(id, "D", out parsed) ||
                !String.Equals(id, parsed.ToString("D"), StringComparison.Ordinal))
                throw InvalidMessage();
        }
    }

    private static InvalidDataException InvalidMessage()
    {
        return new InvalidDataException("The protected host message is invalid.");
    }

    // The wire schemas use a flat object, string arrays, strings, and positive decimal integers.
    // Read that subset directly so duplicate decoded keys and permissive JSON extensions fail.
    private sealed class JsonReader
    {
        private readonly string json;
        private int position;

        internal JsonReader(string json) { this.json = json; }

        internal Dictionary<string, object> ReadFields()
        {
            var fields = new Dictionary<string, object>(StringComparer.Ordinal);
            Require('{');
            if (!Consume('}'))
            {
                do
                {
                    var name = ReadString();
                    if (fields.ContainsKey(name)) throw InvalidMessage();
                    Require(':');
                    fields.Add(name, ReadValue());
                }
                while (Consume(','));
                Require('}');
            }
            SkipWhitespace();
            if (position != json.Length) throw InvalidMessage();
            return fields;
        }

        private object ReadValue()
        {
            SkipWhitespace();
            if (position == json.Length) throw InvalidMessage();
            if (json[position] == '"') return ReadString();
            if (Consume('['))
            {
                var values = new List<string>();
                if (Consume(']')) return values;
                do { values.Add(ReadString()); }
                while (Consume(','));
                Require(']');
                return values;
            }
            if (json[position] < '1' || json[position] > '9') throw InvalidMessage();
            var start = position;
            do { position++; }
            while (position < json.Length && json[position] >= '0' && json[position] <= '9');
            int result;
            if (!Int32.TryParse(json.Substring(start, position - start), NumberStyles.None,
                CultureInfo.InvariantCulture, out result))
                throw InvalidMessage();
            return result;
        }

        private string ReadString()
        {
            Require('"');
            var value = new StringBuilder();
            while (position < json.Length)
            {
                var character = json[position++];
                if (character == '"') return value.ToString();
                if (character < ' ') throw InvalidMessage();
                value.Append(character == '\\' ? ReadEscape() : character);
            }
            throw InvalidMessage();
        }

        private char ReadEscape()
        {
            if (position == json.Length) throw InvalidMessage();
            var escape = json[position++];
            switch (escape)
            {
                case '"': case '\\': case '/': return escape;
                case 'b': return '\b';
                case 'f': return '\f';
                case 'n': return '\n';
                case 'r': return '\r';
                case 't': return '\t';
                case 'u': return ReadUnicodeEscape();
                default: throw InvalidMessage();
            }
        }

        private char ReadUnicodeEscape()
        {
            if (json.Length - position < 4) throw InvalidMessage();

            var value = 0;
            for (var digit = 0; digit < 4; digit++)
            {
                var character = json[position++];
                int nibble;
                if (character >= '0' && character <= '9') nibble = character - '0';
                else if (character >= 'a' && character <= 'f') nibble = character - 'a' + 10;
                else if (character >= 'A' && character <= 'F') nibble = character - 'A' + 10;
                else throw InvalidMessage();
                value = (value << 4) | nibble;
            }
            return (char)value;
        }

        private void Require(char character)
        {
            if (!Consume(character)) throw InvalidMessage();
        }

        private bool Consume(char character)
        {
            SkipWhitespace();
            if (position == json.Length || json[position] != character) return false;
            position++;
            return true;
        }

        private void SkipWhitespace()
        {
            while (position < json.Length && (json[position] == ' ' || json[position] == '\t' ||
                json[position] == '\r' || json[position] == '\n'))
                position++;
        }
    }
}
