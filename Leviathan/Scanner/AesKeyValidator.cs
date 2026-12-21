using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;

namespace Leviathan.Scanner;

// Структура заголовку FPakInfo (UE5) — часткова.
public readonly struct AesPakInfo(Guid guid, uint magic, int ver, long idxOff, long idxSize, long magicFileOffset, bool encIndex)
{
    public const uint PakMagic = 0x5A6F12E1;
    public const int PakInfoMaxSize = 256;

    public readonly Guid EncryptionKeyGuid = guid;
    public readonly uint Magic = magic;
    public readonly int Version = ver;
    public readonly long IndexOffset = idxOff;
    public readonly long IndexSize = idxSize;
    public readonly long MagicFileOffset = magicFileOffset;
    public readonly bool bEncryptedIndex = encIndex;
    public bool IsValid => Magic == PakMagic && Version > 0 && IndexSize > 0;
}

// Валідатор кандидатів: AES-256-ECB дешифрування заголовку pak-індекса.
public sealed class AesKeyValidator
{
    private readonly byte[]? _pakTail;
    private readonly long _pakSize;
    private readonly AesPakInfo _pakInfo;
    private readonly byte[]? _indexFirstBlock;

    public bool HasPakForValidation => _pakTail != null && _indexFirstBlock != null;
    public AesPakInfo Info => _pakInfo;
    public const string NoPakNote = "Pak не надано для валідації.";

    public bool IsPakEncrypted => !IndexLooksLikePlaintextFString();

    private bool IndexLooksLikePlaintextFString()
    {
        if (_indexFirstBlock is null || _indexFirstBlock.Length < 8)
            return false;

        int strLen = BitConverter.ToInt32(_indexFirstBlock, 0);

        if (strLen < 1 || strLen > 256)
            return false;

        int checkLen = Math.Min(strLen * 2, _indexFirstBlock.Length - 4);
        int printable = 0;

        for (int i = 0; i < checkLen; i++)
        {
            byte b = _indexFirstBlock[4 + i];

            if (b == 0x00 || (b >= 0x20 && b <= 0x7E))
                printable++;
            else
                break;
        }

        return printable >= 2;
    }

    public AesKeyValidator()
    {
        _pakTail = null;
        _pakSize = 0;
        _pakInfo = default;
        _indexFirstBlock = null;
    }

    public AesKeyValidator(string pakPath)
    {
        if (!File.Exists(pakPath))
            throw new FileNotFoundException($"pak не знайдено: {pakPath}", pakPath);

        using var fs = new FileStream(pakPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        _pakSize = fs.Length;
        int tailSize = (int)Math.Min(AesPakInfo.PakInfoMaxSize, _pakSize);
        fs.Seek(-tailSize, SeekOrigin.End);
        _pakTail = new byte[tailSize];
        int read = fs.Read(_pakTail, 0, tailSize);

        if (read != tailSize)
            throw new InvalidDataException($"Не вдалося прочитати кінець pak файла: прочитано {read}/{tailSize}.");

        long magicFileOffset = -1;

        for (int i = tailSize - 4; i >= 0; i--)
        {
            if (_pakTail[i] == 0xE1 && _pakTail[i + 1] == 0x12 && _pakTail[i + 2] == 0x6F && _pakTail[i + 3] == 0x5A)
            {
                magicFileOffset = _pakSize - tailSize + i;
                break;
            }
        }

        if (magicFileOffset < 0)
        {
            _pakInfo = default;
            return;
        }

        int magicLocalOffset = (int)(magicFileOffset - (_pakSize - tailSize));

        // Читаємо поля ПІСЛЯ magic (у правильному порядку FPakInfo):
        // +0:  Magic (4)
        // +4:  Version (4)
        // +8:  IndexOffset (8)
        // +16: IndexSize (8)
        // +24: IndexHash (20) — SHA1
        // +44: CompressionMethods (20) [v4+]
        // +64: EncryptedIndexHash (20) [v8+]
        // +84: bEncryptedIndex (1) [v8+] + padding (3)
        // +88: EncryptionKeyGuid (16) [v4+ або v8+]

        int version = 0;

        if (magicLocalOffset + 8 <= tailSize)
            version = BitConverter.ToInt32(_pakTail, magicLocalOffset + 4);

        long indexOffset = 0;

        if (magicLocalOffset + 16 <= tailSize)
            indexOffset = BitConverter.ToInt64(_pakTail, magicLocalOffset + 8);

        long indexSize = 0;

        if (magicLocalOffset + 24 <= tailSize)
            indexSize = BitConverter.ToInt64(_pakTail, magicLocalOffset + 16);

        if (version < 1 || version > 20 || indexOffset < 0 || indexOffset >= _pakSize || indexSize <= 0 || indexSize > _pakSize || indexOffset + indexSize > _pakSize)
        {
            _pakInfo = default;
            _indexFirstBlock = null;
            return;
        }

        Guid guid = Guid.Empty;
        bool bEncryptedIndex = false;

        if (version >= 8)
        {
            // v8+: bEncryptedIndex at magic+84, Guid at magic+88
            if (magicLocalOffset + 85 <= tailSize)
                bEncryptedIndex = _pakTail[magicLocalOffset + 84] != 0;

            if (magicLocalOffset + 104 <= tailSize)
            {
                byte[] guidBytes = new byte[16];
                Array.Copy(_pakTail, magicLocalOffset + 88, guidBytes, 0, 16);
                guid = new Guid(guidBytes);
            }
        }
        else if (version >= 4)
        {
            // v4-v7: Guid at magic+64 (після IndexHash + CompressionMethods)
            if (magicLocalOffset + 80 <= tailSize)
            {
                byte[] guidBytes = new byte[16];
                Array.Copy(_pakTail, magicLocalOffset + 64, guidBytes, 0, 16);
                guid = new Guid(guidBytes);
            }
        }

        _pakInfo = new AesPakInfo(guid, AesPakInfo.PakMagic, version, indexOffset, indexSize, magicFileOffset, bEncryptedIndex);

        if (_pakInfo.IsValid && indexOffset >= 0 && indexOffset + 16 <= _pakSize)
        {
            fs.Seek(indexOffset, SeekOrigin.Begin);
            _indexFirstBlock = new byte[16];
            read = fs.Read(_indexFirstBlock, 0, 16);

            if (read != 16)
                _indexFirstBlock = null;
        }
    }

    public AesValidationResult Validate(AesKeyCandidate candidate)
    {
        if (!HasPakForValidation)
            return new AesValidationResult(false, NoPakNote);

        if (!_pakInfo.IsValid)
            return new AesValidationResult(false, "Pak не розпарсено (немає magic).");

        if (candidate.KeyBytes.Length != 32)
            return new AesValidationResult(false, "Кандидат не 32-байтний.");

        try
        {
            var decrypted = Aes256EcbDecrypt(candidate.KeyBytes, _indexFirstBlock!);
            if (LooksLikeValidFString(decrypted))
            {
                int strLen = BitConverter.ToInt32(decrypted, 0);
                string preview = ExtractPrintable(decrypted, 4, Math.Min(strLen, 12));
                return new AesValidationResult(true, $"Pak-index FString len={strLen}, preview=\"{preview}\", UE-pak-v{_pakInfo.Version}");
            }
            return new AesValidationResult(false,
                $"Розшифрований блок не FString: {Convert.ToHexString(decrypted).ToLowerInvariant()}");
        }
        catch (Exception ex)
        {
            return new AesValidationResult(false, $"AES-помилка: {ex.Message}");
        }
    }

    public bool IsIndexKey(byte[] key32)
    {
        if (!HasPakForValidation)
            return false;

        var plain = Aes256EcbDecrypt(key32, _indexFirstBlock!);
        int length = BitConverter.ToInt32(plain, 0);

        return length is > 3 and < 1024 && plain.AsSpan(4, 3).SequenceEqual("../"u8);
    }

    public static byte[] Aes256EcbDecrypt(byte[] key32, byte[] ciphertext16)
    {
        if (key32.Length != 32)
            throw new ArgumentException("AES-256 ключ має бути 32 байти.", nameof(key32));
        if (ciphertext16.Length != 16)
            throw new ArgumentException("Блок має бути 16 байт.", nameof(ciphertext16));

        var engine = new AesEngine();
        engine.Init(false, new KeyParameter(key32));
        var output = new byte[16];
        engine.ProcessBlock(ciphertext16, 0, output, 0);
        return output;
    }

    private static bool LooksLikeValidFString(byte[] block)
    {
        if (block.Length < 8)
            return false;

        int strLen = BitConverter.ToInt32(block, 0);

        if (strLen < 1 || strLen > 256)
            return false;

        int checkLen = Math.Min(strLen, block.Length - 4);
        int printable = 0;

        for (int i = 0; i < checkLen; i++)
        {
            byte b = block[4 + i];

            if (b == 0x00 || (b >= 0x20 && b <= 0x7E))
                printable++;
            else
                break;
        }

        return printable >= 1;
    }

    private static string ExtractPrintable(byte[] block, int offset, int count)
    {
        var sb = new System.Text.StringBuilder();

        for (int i = 0; i < count && offset + i < block.Length; i++)
        {
            byte b = block[offset + i];

            if (b == 0)
                break;

            if (b >= 0x20 && b <= 0x7E)
                sb.Append((char)b);

            else sb.Append('?');
        }

        return sb.ToString();
    }
}

public readonly record struct AesValidationResult(bool IsValid, string Note);
