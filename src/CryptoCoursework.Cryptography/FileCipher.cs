using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CryptoCoursework.Cryptography;

/// <summary>Encrypts and decrypts files with a random 32-byte master key.</summary>
public static class FileCipher
{
    public const int KeySize = 32;

    private const int SaltSize = 16;
    private const int TagSize = 32;
    private const int AlgorithmOffset = 4;
    private static ReadOnlySpan<byte> LegacyMagic => "CCW1"u8;
    private static ReadOnlySpan<byte> Magic => "CCW2"u8;

    public static Task EncryptAsync(string sourcePath, string destinationPath, FileCipherAlgorithm algorithm,
        ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default) =>
        EncryptFileAsync(sourcePath, destinationPath, algorithm, FileCipherMode.Cbc, key, legacy: true, cancellationToken);

    public static Task EncryptAsync(string sourcePath, string destinationPath, FileCipherAlgorithm algorithm,
        FileCipherMode mode, ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default) =>
        EncryptFileAsync(sourcePath, destinationPath, algorithm, mode, key, legacy: false, cancellationToken);

    private static Task EncryptFileAsync(string sourcePath, string destinationPath, FileCipherAlgorithm algorithm,
        FileCipherMode mode, ReadOnlyMemory<byte> key, bool legacy, CancellationToken cancellationToken)
    {
        int blockSize = GetBlockSize(algorithm);
        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        byte[] header = CreateHeader(algorithm, mode, blockSize, legacy);
        return TransformFileAsync(sourcePath, destinationPath, key,
            (source, destination) => EncryptCoreAsync(source, destination, header, mode, blockSize, key, cancellationToken),
            cancellationToken);
    }

    public static Task DecryptAsync(string sourcePath, string destinationPath, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        return TransformFileAsync(sourcePath, destinationPath, key,
            (source, destination) => DecryptCoreAsync(source, destination, key, cancellationToken),
            cancellationToken);
    }

    private static async Task TransformFileAsync(string sourcePath, string destinationPath, ReadOnlyMemory<byte> key,
        Func<FileStream, FileStream, Task> transform, CancellationToken cancellationToken)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException("The master key must be exactly 32 bytes.", nameof(key));
        }

        cancellationToken.ThrowIfCancellationRequested();
        string destination = Path.GetFullPath(destinationPath);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".{Guid.NewGuid():N}.tmp");
        bool removeTemporary = false;

        try
        {
            await using (var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read,
                bufferSize: 65536, useAsync: true))
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 65536, useAsync: true))
            {
                removeTemporary = true;
                await transform(input, output);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination);
            removeTemporary = false;
        }
        finally
        {
            if (removeTemporary)
            {
                File.Delete(temporary);
            }
        }
    }

    private static byte[] CreateHeader(FileCipherAlgorithm algorithm, FileCipherMode mode, int blockSize, bool legacy)
    {
        int prefixSize = AlgorithmOffset + (legacy ? 1 : 2);
        byte[] header = new byte[prefixSize + GetHeaderSuffixSize(mode, blockSize)];
        (legacy ? LegacyMagic : Magic).CopyTo(header);
        header[AlgorithmOffset] = (byte)algorithm;
        if (!legacy)
        {
            header[AlgorithmOffset + 1] = (byte)mode;
        }

        RandomNumberGenerator.Fill(header.AsSpan(prefixSize));
        if (mode == FileCipherMode.RandomDelta)
        {
            // An odd step has a full period modulo the power-of-two counter range.
            header[^1] |= 1;
        }

        return header;
    }

    private static async Task EncryptCoreAsync(FileStream input, FileStream output, byte[] header,
        FileCipherMode mode, int blockSize, ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
    {
        using IncrementalHash mac = CreateFileKeys(key.Span, header, mode, blockSize, out BlockModeTransform transform);
        mac.AppendData(header);
        await output.WriteAsync(header, cancellationToken);

        byte[] block = new byte[blockSize];
        byte[] encrypted = new byte[blockSize];
        int count;
        do
        {
            count = await input.ReadAtLeastAsync(block, blockSize, false, cancellationToken);
            if (count < blockSize)
            {
                block.AsSpan(count).Fill((byte)(blockSize - count));
            }

            transform.Transform(block, encrypted, encrypt: true);
            mac.AppendData(encrypted);
            await output.WriteAsync(encrypted, cancellationToken);
        }
        while (count == blockSize);

        await output.WriteAsync(mac.GetHashAndReset(), cancellationToken);
    }

    private static async Task DecryptCoreAsync(FileStream input, FileStream output, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken)
    {
        var (header, mode, blockSize) = await ReadHeaderAsync(input, cancellationToken);
        long ciphertextLength = input.Length - header.Length - TagSize;
        if (ciphertextLength < blockSize || ciphertextLength % blockSize != 0)
        {
            throw new InvalidDataException("The encrypted file has an invalid length.");
        }

        using IncrementalHash mac = CreateFileKeys(key.Span, header, mode, blockSize, out BlockModeTransform transform);
        mac.AppendData(header);

        byte[] block = new byte[blockSize];
        byte[] plaintext = new byte[blockSize];
        for (long remaining = ciphertextLength; remaining > 0; remaining -= blockSize)
        {
            await input.ReadExactlyAsync(block, cancellationToken);
            mac.AppendData(block);
            transform.Transform(block, plaintext, encrypt: false);
            if (remaining > blockSize)
            {
                await output.WriteAsync(plaintext, cancellationToken);
            }
        }

        byte[] tag = new byte[TagSize];
        await input.ReadExactlyAsync(tag, cancellationToken);
        if (!CryptographicOperations.FixedTimeEquals(tag, mac.GetHashAndReset()))
        {
            throw new CryptographicException("The key is incorrect or the encrypted file was modified.");
        }

        int padding = plaintext[^1];
        if (padding < 1 || padding > blockSize || plaintext.AsSpan(blockSize - padding).ContainsAnyExcept((byte)padding))
        {
            throw new InvalidDataException("The encrypted file has invalid padding.");
        }

        await output.WriteAsync(plaintext.AsMemory(0, blockSize - padding), cancellationToken);
    }

    private static async Task<(byte[] Header, FileCipherMode Mode, int BlockSize)> ReadHeaderAsync(
        FileStream input, CancellationToken cancellationToken)
    {
        // The extra byte belongs to the salt in CCW1 and to the mode field in CCW2.
        byte[] prefix = new byte[AlgorithmOffset + 2];
        if (await input.ReadAtLeastAsync(prefix, prefix.Length, false, cancellationToken) != prefix.Length)
        {
            throw new InvalidDataException("The file header is invalid.");
        }

        bool legacy = prefix.AsSpan(0, AlgorithmOffset).SequenceEqual(LegacyMagic);
        if (!legacy && !prefix.AsSpan(0, AlgorithmOffset).SequenceEqual(Magic))
        {
            throw new InvalidDataException("The file header is invalid.");
        }

        var algorithm = (FileCipherAlgorithm)prefix[AlgorithmOffset];
        if (!Enum.IsDefined(algorithm))
        {
            throw new InvalidDataException("The file uses an unknown cipher.");
        }

        FileCipherMode mode = legacy ? FileCipherMode.Cbc : (FileCipherMode)prefix[AlgorithmOffset + 1];
        if (!Enum.IsDefined(mode))
        {
            throw new InvalidDataException("The file uses an unknown mode.");
        }

        int blockSize = GetBlockSize(algorithm);
        int prefixSize = AlgorithmOffset + (legacy ? 1 : 2);
        byte[] header = new byte[prefixSize + GetHeaderSuffixSize(mode, blockSize)];
        prefix.CopyTo(header, 0);
        int rest = header.Length - prefix.Length;
        if (await input.ReadAtLeastAsync(header.AsMemory(prefix.Length), rest, false, cancellationToken) != rest)
        {
            throw new InvalidDataException("The file header is truncated.");
        }

        if (mode == FileCipherMode.RandomDelta && (header[^1] & 1) == 0)
        {
            throw new InvalidDataException("The RandomDelta step must be odd.");
        }

        return (header, mode, blockSize);
    }

    private static IncrementalHash CreateFileKeys(ReadOnlySpan<byte> key, ReadOnlySpan<byte> header,
        FileCipherMode mode, int blockSize, out BlockModeTransform transform)
    {
        int prefixSize = AlgorithmOffset + (header[..AlgorithmOffset].SequenceEqual(LegacyMagic) ? 1 : 2);
        ReadOnlySpan<byte> iv = mode == FileCipherMode.Ecb ? [] : header.Slice(prefixSize + SaltSize, blockSize);
        ulong step = mode == FileCipherMode.RandomDelta ? BinaryPrimitives.ReadUInt64BigEndian(header[^sizeof(ulong)..]) : 1;
        Span<byte> derived = stackalloc byte[2 * KeySize];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, derived, header.Slice(prefixSize, SaltSize), header[..prefixSize]);
            IBlockCipher cipher = (FileCipherAlgorithm)header[AlgorithmOffset] == FileCipherAlgorithm.Rc5
                ? new Rc5(derived[..16]) : new Twofish(derived[..KeySize]);
            transform = new BlockModeTransform(cipher, mode, iv, step);
            return IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, derived[KeySize..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private static int GetHeaderSuffixSize(FileCipherMode mode, int blockSize) =>
        SaltSize + (mode == FileCipherMode.Ecb ? 0 : blockSize) + (mode == FileCipherMode.RandomDelta ? sizeof(ulong) : 0);

    private static int GetBlockSize(FileCipherAlgorithm algorithm) => algorithm switch
    {
        FileCipherAlgorithm.Rc5 => 8,
        FileCipherAlgorithm.Twofish => 16,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };
}
