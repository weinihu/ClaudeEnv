using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

internal sealed class LicenseClient : IDisposable
{
    private readonly Uri origin;
    private readonly RSACryptoServiceProvider device;
    private readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 32768 };

    internal LicenseClient()
    {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("license-origin"))
        using (var reader = new StreamReader(stream))
            origin = new Uri(reader.ReadToEnd().Trim(), UriKind.Absolute);
        if (origin.Scheme != "https" && (origin.Scheme != "http" || origin.Host != "127.0.0.1"))
            throw new IOException("授权地址必须使用 HTTPS。");

        var parameters = new CspParameters(24) {
            KeyContainerName = "NetworkSettings.Claude.Commercial.v1." + HexHash(origin.AbsoluteUri),
            Flags = CspProviderFlags.UseNonExportableKey | CspProviderFlags.NoPrompt
        };
        device = new RSACryptoServiceProvider(2048, parameters);
        device.PersistKeyInCsp = true;
    }

    internal string Activate(string card)
    {
        var normalized = card.Trim().ToUpperInvariant();
        if (!IsCardFormat(normalized))
            throw new FormatException("请输入完整的 16 位卡密或旧版 NS- 卡密。");
        var token = Post("activate", normalized).token;
        if (String.IsNullOrWhiteSpace(token)) throw new IOException("授权服务未返回激活凭证。");
        return token;
    }

    internal static bool IsCardFormat(string value)
    {
        return System.Text.RegularExpressions.Regex.IsMatch(value, @"\A(?:[2-9A-HJ-NP-Z]{16}|NS-[A-F0-9]{48})\z",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    }

    internal string ClientId
    {
        get
        {
            var key = device.ExportParameters(false);
            // DER SubjectPublicKeyInfo header for a 2048-bit RSA key with exponent 65537.
            var header = Convert.FromBase64String("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA");
            using (var bytes = new MemoryStream())
            using (var sha = SHA256.Create())
            {
                bytes.Write(header, 0, header.Length);
                bytes.Write(key.Modulus, 0, key.Modulus.Length);
                bytes.WriteByte(2);
                bytes.WriteByte((byte)key.Exponent.Length);
                bytes.Write(key.Exponent, 0, key.Exponent.Length);
                return BitConverter.ToString(sha.ComputeHash(bytes.ToArray()), 0, 16).Replace("-", "");
            }
        }
    }

    internal void RegisterProxy(string token, ExitEndpoint endpoint)
    {
        if (!Post("proxy", token, endpoint).saved)
            throw new IOException("授权服务未确认代理登记。");
    }

    internal RoutingPolicy Check(string token)
    {
        var policy = Post("check", token).policy;
        if (policy == null || !policy.IsValid())
            throw new IOException("授权服务返回的分流策略不兼容。");
        return policy;
    }

    private Response Post(string action, string credential, ExitEndpoint endpoint = null)
    {
        var key = device.ExportParameters(false);
        var bytes = new byte[18];
        using (var random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
        var nonce = Base64Url(bytes);
        var time = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var message = String.Join("\n", "NS1", action, time.ToString(CultureInfo.InvariantCulture), nonce, HexHash(credential));
        var proxy = endpoint == null ? null : new { scheme = endpoint.Scheme, host = endpoint.Host, port = endpoint.Port };
        if (proxy != null)
            message += "\n" + HexHash(json.Serialize(new object[] { proxy.scheme, proxy.host, proxy.port }));
        var signature = device.SignData(Encoding.UTF8.GetBytes(message), CryptoConfig.MapNameToOID("SHA256"));
        var body = Encoding.UTF8.GetBytes(json.Serialize(new {
            credential, n = Base64Url(key.Modulus), e = Base64Url(key.Exponent),
            time, nonce, signature = Base64Url(signature), proxy
        }));
        var request = (HttpWebRequest)WebRequest.Create(new Uri(origin, "/v1/" + action));
        request.Method = "POST";
        request.ContentType = "application/json";
        request.ContentLength = body.Length;
        request.Timeout = 10000;
        request.ReadWriteTimeout = 10000;
        request.AllowAutoRedirect = false;
        request.Proxy = null;
        try
        {
            using (var stream = request.GetRequestStream()) stream.Write(body, 0, body.Length);
            using (var response = (HttpWebResponse)request.GetResponse())
            {
                if (response.StatusCode != HttpStatusCode.OK)
                    throw new IOException("授权服务返回了异常状态。");
                return ReadResponse(response);
            }
        }
        catch (WebException error)
        {
            if (error.Response == null)
                throw new IOException(origin.IsLoopback ? "无法连接本机授权服务。请在服务端点「启动服务」，并确认端口为 " +
                    origin.Port + "。" : "无法连接授权服务。请检查网络后重试。");
            using (var response = error.Response)
            {
                var code = ReadResponse(response).error;
                switch (code)
                {
                    case "bound": throw new IOException("这张卡密已绑定到首次激活的设备。换设备请联系卖家换发卡密。");
                    case "revoked": throw new InvalidLicenseException("这张卡密已被撤销。请联系卖家。");
                    case "invalid": throw new InvalidLicenseException(action == "activate" ?
                        "卡密无效，请核对后重试。" : "当前授权已失效。请输入有效卡密重新激活。");
                    case "clock": throw new IOException("电脑时间与授权服务相差过大，请先同步系统时间。");
                    case "busy": throw new IOException("授权服务繁忙，请稍后重试。");
                    default: throw new IOException("授权校验失败，请重试或联系卖家。");
                }
            }
        }
    }

    private Response ReadResponse(WebResponse response)
    {
        using (var reader = new StreamReader(response.GetResponseStream()))
        {
            var buffer = new char[32769];
            var size = reader.ReadBlock(buffer, 0, buffer.Length);
            if (size == buffer.Length) throw new IOException("授权响应过大。");
            try { return json.Deserialize<Response>(new string(buffer, 0, size)) ?? new Response(); }
            catch (ArgumentException) { throw new IOException("授权响应格式无效。"); }
            catch (InvalidOperationException) { throw new IOException("授权响应格式无效。"); }
        }
    }

    internal static string HexHash(string value)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(value))).Replace("-", "").ToLowerInvariant();
    }

    private static string Base64Url(byte[] value)
    { return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_'); }

    public void Dispose() { device.Dispose(); }

    private sealed class Response
    {
        public string token { get; set; }
        public string error { get; set; }
        public RoutingPolicy policy { get; set; }
        public bool saved { get; set; }
    }
}

internal sealed class InvalidLicenseException : IOException
{
    internal InvalidLicenseException(string message) : base(message) { }
}

internal sealed class LocalLicense
{
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    private static readonly string PathName = ResolvePath();

    public string Token { get; set; }
    public string Proxy { get; set; }
    public string GuardedProxyHash { get; set; }
    public string GuardedExit { get; set; }
    public ClaudeProxyEnvironmentState ProxyEnvironment { get; set; }
    public string ClaudeCodeExecutable { get; set; }
    public string ClaudeCodeWorkingDirectory { get; set; }

    internal static LocalLicense Load()
    {
        if (!File.Exists(PathName)) return new LocalLicense();
        var data = ProtectedData.Unprotect(File.ReadAllBytes(PathName), null, DataProtectionScope.CurrentUser);
        return Json.Deserialize<LocalLicense>(Encoding.UTF8.GetString(data)) ?? new LocalLicense();
    }

    internal void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PathName));
        var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(Json.Serialize(this)), null, DataProtectionScope.CurrentUser);
        var temporary = PathName + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temporary, data);
            if (File.Exists(PathName)) File.Replace(temporary, PathName, null);
            else File.Move(temporary, PathName);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private static string ResolvePath()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var filename = "standalone-trial";
        if (assembly.GetManifestResourceInfo("trial-policy") == null)
        {
            using (var stream = assembly.GetManifestResourceStream("license-origin"))
            using (var reader = new StreamReader(stream)) filename = LicenseClient.HexHash(reader.ReadToEnd().Trim());
        }
        if (PrivateMihomoRuntime.Available) filename += "-private-preview";
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetworkSettings-Claude-Sales", filename + ".dpapi");
    }
}
