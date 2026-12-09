using System.Net.Http;
using System.Security.Cryptography;

public class SecurityRuleFixtures
{
    public void Check()
    {
        var handler = new HttpClientHandler();
        // ruleid: azesp-csharp-insecure-tls-validation
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        // ok: azesp-csharp-insecure-tls-validation
        var safeHandler = new HttpClientHandler();
        // ruleid: azesp-csharp-weak-hash-md5
        using var md5 = MD5.Create();
        // ruleid: azesp-csharp-weak-hash-sha1
        using var sha1 = SHA1.Create();
        // ok: azesp-csharp-weak-hash-md5, azesp-csharp-weak-hash-sha1
        using var sha256 = SHA256.Create();
    }
}
