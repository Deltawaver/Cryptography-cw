using System.Security.Cryptography;

namespace CryptoCoursework.Cryptography;

/// <summary>Encrypts and decrypts files with a random 32-byte master key.</summary>
public static class FileCipher
{
    public const int KeySize = 32;

    private const int SaltSize = 16;
    private const int TagSize = 32;
    private const int AlgorithmOffset = 4;
    private const int SaltOffset = AlgorithmOffset + 1;
    private const int HeaderPrefixSize = SaltOffset + SaltSize;

    private static ReadOnlySpan<byte> Magic => "CCW1"u8;

    public static Task EncryptAsync(string sourcePath, string destinationPath, FileCipherAlgorithm algorithm,
        ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        int blockSize = GetBlockSize(algorithm);
        return TransformFileAsync(sourcePath, destinationPath, key,
            (source, destination) => EncryptCoreAsync(source, destination, algorithm, blockSize, key, cancellationToken),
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

    private static async Task EncryptCoreAsync(FileStream input, FileStream output, FileCipherAlgorithm algorithm,
        int blockSize, ReadOnlyMemory<byte> key, CancellationToken cancellationToken)
    {
        byte[] header = new byte[HeaderPrefixSize + blockSize];
        Magic.CopyTo(header);
        header[AlgorithmOffset] = (byte)algorithm;
        RandomNumberGenerator.Fill(header.AsSpan(SaltOffset));

        using IncrementalHash mac = CreateFileKeys(key.Span, header.AsSpan(SaltOffset, SaltSize), algorithm,
            out IBlockCipher cipher);
        mac.AppendData(header);
        await output.WriteAsync(header, cancellationToken);

        byte[] block = new byte[blockSize];
        byte[] previous = header[HeaderPrefixSize..];
        int count;
        do
        {
            count = await input.ReadAtLeastAsync(block, blockSize, false,
                cancellationToken: cancellationToken);
            if (count < blockSize)
            {
                block.AsSpan(count).Fill((byte)(blockSize - count));
            }

            XorBlock(block, previous);
            cipher.EncryptBlock(block, previous);
            mac.AppendData(previous);
            await output.WriteAsync(previous, cancellationToken);
        }
        while (count == blockSize);

        await output.WriteAsync(mac.GetHashAndReset(), cancellationToken);
    }

    private static async Task DecryptCoreAsync(FileStream input, FileStream output, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken)
    {
        byte[] prefix = new byte[HeaderPrefixSize];
        if (input.Length < prefix.Length || await input.ReadAtLeastAsync(prefix, prefix.Length,
            false, cancellationToken: cancellationToken) != prefix.Length
            || !prefix.AsSpan(0, Magic.Length).SequenceEqual(Magic))
        {
            throw new InvalidDataException("The file header is invalid.");
        }

        var algorithm = (FileCipherAlgorithm)prefix[AlgorithmOffset];
        if (algorithm is not (FileCipherAlgorithm.Rc5 or FileCipherAlgorithm.Twofish))
        {
            throw new InvalidDataException("The file uses an unknown cipher.");
        }

        int blockSize = GetBlockSize(algorithm);
        long ciphertextLength = input.Length - prefix.Length - blockSize - TagSize;
        if (ciphertextLength < blockSize || ciphertextLength % blockSize != 0)
        {
            throw new InvalidDataException("The encrypted file has an invalid length.");
        }

        using IncrementalHash mac = CreateFileKeys(key.Span, prefix.AsSpan(SaltOffset, SaltSize), algorithm,
            out IBlockCipher cipher);
        byte[] previous = new byte[blockSize];
        await input.ReadExactlyAsync(previous, cancellationToken);
        mac.AppendData(prefix);
        mac.AppendData(previous);

        byte[] block = new byte[blockSize];
        byte[] plaintext = new byte[blockSize];
        for (long remaining = ciphertextLength; remaining > 0; remaining -= blockSize)
        {
            await input.ReadExactlyAsync(block, cancellationToken);
            mac.AppendData(block);
            cipher.DecryptBlock(block, plaintext);
            XorBlock(plaintext, previous);
            (block, previous) = (previous, block);

            // Keep the last block for padding validation after checking the tag.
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

    private static IncrementalHash CreateFileKeys(ReadOnlySpan<byte> key, ReadOnlySpan<byte> salt,
        FileCipherAlgorithm algorithm, out IBlockCipher cipher)
    {
        Span<byte> derived = stackalloc byte[2 * KeySize];
        Span<byte> context = stackalloc byte[Magic.Length + 1];
        Magic.CopyTo(context);
        context[^1] = (byte)algorithm;
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, derived, salt, context);
            cipher = algorithm == FileCipherAlgorithm.Rc5 ? new Rc5(derived[..16]) : new Twofish(derived[..KeySize]);
            return IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, derived[KeySize..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
        }
    }

    private static int GetBlockSize(FileCipherAlgorithm algorithm) => algorithm switch
    {
        FileCipherAlgorithm.Rc5 => 8,
        FileCipherAlgorithm.Twofish => 16,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    private static void XorBlock(Span<byte> block, ReadOnlySpan<byte> previous)
    {
        for (int index = 0; index < block.Length; index++)
        {
            block[index] ^= previous[index];
        }
    }
}
