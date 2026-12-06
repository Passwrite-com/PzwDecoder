using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Konscious.Security.Cryptography;

namespace PzwDecoder;

internal static class Program
{
    private const int SupportedEnvelopeVersion = 3;
    private const int SaltSizeBytes = 16;
    private const int KeySizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;
    private const int MaxDecompressedBytes = 64 * 1024 * 1024; // 64 MiB

    private static readonly JsonSerializerOptions ReadJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static int Main(string[] args)
    {
        try
        {
            var filePath = args.Length > 0
                ? NormalizePath(args[0])
                : PromptForFilePath();

            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                Console.Error.WriteLine($"Error: file does not exist: {filePath}");
                return 1;
            }

            var jsonEnvelope = File.ReadAllText(filePath, Encoding.UTF8);
            var envelope = JsonSerializer.Deserialize<EncryptedVaultEnvelope>(jsonEnvelope, ReadJsonOptions)
                ?? throw new InvalidDataException("The .pzw file is empty or contains invalid JSON.");

            if (envelope.Version != SupportedEnvelopeVersion)
            {
                Console.Error.WriteLine(
                    $"Error: unsupported envelope version: {envelope.Version}. This decoder only supports version {SupportedEnvelopeVersion}.");
                return 1;
            }

            var password = PromptForPassword();
            if (string.IsNullOrEmpty(password))
            {
                Console.Error.WriteLine("Error: password cannot be empty.");
                return 1;
            }

            var (slotRole, decryptedJson) = DecryptEnvelope(envelope, password);

            Console.WriteLine();
            Console.WriteLine($"--- Decrypted successfully (slot: {slotRole}) ---");
            Console.WriteLine(FormatJsonIfValid(decryptedJson));
            return 0;
        }
        catch (CryptographicException)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine("Error: invalid password or the file has been modified (AES-GCM tag verification failed).");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine();
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static (string SlotRole, string PlaintextJson) DecryptEnvelope(EncryptedVaultEnvelope envelope, string password)
    {
        var primarySlot = new EncryptedVaultSlot
        {
            Version = envelope.Version,
            Kdf = envelope.Kdf,
            KdfParams = envelope.KdfParams,
            Salt = envelope.Salt,
            Nonce = envelope.Nonce,
            Tag = envelope.Tag,
            Ciphertext = envelope.Ciphertext
        };

        try
        {
            var json = DecryptSlot(primarySlot, password, role: "primary");
            return ("primary", json);
        }
        catch (CryptographicException) when (envelope.SecondarySlot is not null)
        {
            var secondaryVersion = envelope.SecondarySlot.Version ?? envelope.Version;
            if (secondaryVersion != SupportedEnvelopeVersion)
            {
                throw;
            }

            var json = DecryptSlot(envelope.SecondarySlot, password, role: "secondary");
            return ("secondary", json);
        }
    }

    private static string DecryptSlot(EncryptedVaultSlot slot, string password, string role)
    {
        var effectiveKdf = string.IsNullOrWhiteSpace(slot.Kdf) ? "Argon2id" : slot.Kdf;
        if (!string.Equals(effectiveKdf, "Argon2id", StringComparison.OrdinalIgnoreCase))
        {
            throw new NotSupportedException($"Unsupported KDF algorithm: {effectiveKdf}");
        }

        var kdfParams = slot.KdfParams ?? throw new InvalidDataException("Missing KDF parameters in file.");
        ValidateKdfParameters(kdfParams);

        var salt = Convert.FromBase64String(slot.Salt);
        if (salt.Length < SaltSizeBytes)
        {
            throw new InvalidDataException($"Invalid salt length (expected at least {SaltSizeBytes} bytes).");
        }

        var nonce = Convert.FromBase64String(slot.Nonce);
        if (nonce.Length != NonceSizeBytes)
        {
            throw new InvalidDataException($"Invalid nonce length (expected {NonceSizeBytes} bytes).");
        }

        var tag = Convert.FromBase64String(slot.Tag);
        if (tag.Length != TagSizeBytes)
        {
            throw new InvalidDataException($"Invalid GCM tag length (expected {TagSizeBytes} bytes).");
        }

        var ciphertext = Convert.FromBase64String(slot.Ciphertext);
        var associatedData = BuildAssociatedData(SupportedEnvelopeVersion, role, effectiveKdf, kdfParams, slot.Salt);

        var key = DeriveKeyArgon2id(password, salt, kdfParams);
        var plaintext = new byte[ciphertext.Length];

        try
        {
            using var aesGcm = new AesGcm(key, TagSizeBytes);
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);

            var jsonBytes = IsGzipCompressed(plaintext) ? DecompressGzip(plaintext) : plaintext;
            try
            {
                return Encoding.UTF8.GetString(jsonBytes).TrimEnd();
            }
            finally
            {
                if (!ReferenceEquals(jsonBytes, plaintext))
                {
                    CryptographicOperations.ZeroMemory(jsonBytes);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] DeriveKeyArgon2id(string password, byte[] salt, KdfParameters kdf)
    {
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            using var argon2 = new Argon2id(passwordBytes)
            {
                Salt = salt,
                MemorySize = kdf.MemorySizeKb,
                Iterations = kdf.Iterations,
                DegreeOfParallelism = kdf.DegreeOfParallelism
            };

            return argon2.GetBytes(KeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static byte[] BuildAssociatedData(
        int version,
        string role,
        string kdf,
        KdfParameters kdfParams,
        string saltBase64)
    {
        var aad = string.Create(
            CultureInfo.InvariantCulture,
            $"passwrite-v{version}:{role}:{kdf}:{kdfParams.MemorySizeKb}:{kdfParams.Iterations}:{kdfParams.DegreeOfParallelism}:{saltBase64}");
        return Encoding.UTF8.GetBytes(aad);
    }

    private static void ValidateKdfParameters(KdfParameters kdf)
    {
        if (kdf.MemorySizeKb is < 1 or > 1_048_576)
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "Invalid KDF parameter: MemorySizeKb.");
        }

        if (kdf.Iterations is < 1 or > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "Invalid KDF parameter: Iterations.");
        }

        if (kdf.DegreeOfParallelism is < 1 or > 16)
        {
            throw new ArgumentOutOfRangeException(nameof(kdf), "Invalid KDF parameter: DegreeOfParallelism.");
        }
    }

    private static bool IsGzipCompressed(byte[] data) =>
        data.Length >= 2 && data[0] == 0x1F && data[1] == 0x8B;

    private static byte[] DecompressGzip(byte[] compressed)
    {
        using var input = new MemoryStream(compressed);
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();

        var buffer = new byte[8192];
        var totalRead = 0;
        int read;
        while ((read = gzip.Read(buffer, 0, buffer.Length)) > 0)
        {
            totalRead += read;
            if (totalRead > MaxDecompressedBytes)
            {
                throw new InvalidDataException("Decompressed payload exceeds the 64 MiB safety limit.");
            }

            output.Write(buffer, 0, read);
        }

        return output.ToArray();
    }

    private static string FormatJsonIfValid(string rawText)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawText);
            return JsonSerializer.Serialize(doc.RootElement, PrettyJsonOptions);
        }
        catch (JsonException)
        {
            return rawText;
        }
    }

    private static string PromptForFilePath()
    {
        Console.Write("Path to .pzw file: ");
        return NormalizePath(Console.ReadLine() ?? string.Empty);
    }

    private static string NormalizePath(string path) =>
        path.Trim().Trim('"');

    private static string PromptForPassword()
    {
        Console.Write("Master Password: ");
        if (Console.IsInputRedirected)
        {
            var line = Console.ReadLine() ?? string.Empty;
            Console.WriteLine();
            return line;
        }

        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return sb.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (sb.Length > 0)
                {
                    sb.Length--;
                    Console.Write("\b \b");
                }
                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
                Console.Write('*');
            }
        }
    }

    private sealed class EncryptedVaultEnvelope
    {
        public int Version { get; set; }
        public string Kdf { get; set; } = string.Empty;
        public KdfParameters? KdfParams { get; set; }
        public string Salt { get; set; } = string.Empty;
        public string Nonce { get; set; } = string.Empty;
        public string Tag { get; set; } = string.Empty;
        public string Ciphertext { get; set; } = string.Empty;
        public EncryptedVaultSlot? SecondarySlot { get; set; }
    }

    private sealed class EncryptedVaultSlot
    {
        public int? Version { get; set; }
        public string Kdf { get; set; } = string.Empty;
        public KdfParameters? KdfParams { get; set; }
        public string Salt { get; set; } = string.Empty;
        public string Nonce { get; set; } = string.Empty;
        public string Tag { get; set; } = string.Empty;
        public string Ciphertext { get; set; } = string.Empty;
    }

    private sealed class KdfParameters
    {
        public int MemorySizeKb { get; set; }
        public int Iterations { get; set; }
        public int DegreeOfParallelism { get; set; }
    }
}
