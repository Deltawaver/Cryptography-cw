using System.Security.Cryptography;
using CryptoCoursework.Cryptography;

namespace CryptoCoursework.Tests;

public sealed class FileCipherTests : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("CryptoCoursework-").FullName;
    private readonly byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize);

    public static IEnumerable<object[]> ModeSizes()
    {
        foreach (FileCipherAlgorithm algorithm in Enum.GetValues<FileCipherAlgorithm>())
        {
            int blockSize = algorithm == FileCipherAlgorithm.Rc5 ? 8 : 16;
            foreach (FileCipherMode mode in Enum.GetValues<FileCipherMode>())
            {
                foreach (int length in new[] { 0, blockSize - 1, blockSize, 2 * blockSize + 1 })
                {
                    yield return [algorithm, mode, length];
                }
            }
        }
    }

    [Fact]
    public async Task DecryptsFixtureFromTheOriginalCcw1Writer()
    {
        // Generated with the Twofish writer at ef211aa, before CCW2 was introduced.
        byte[] legacyKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        byte[] container = Convert.FromHexString(
            "434357310283BC030F8C2EEE329B6F1584167672A6A42C94741A677418742E7D2" +
            "026D2A7726E5E318C2744074421E759E58D3ED340FEA6C63F56BA0C5D67B891BD" +
            "C2A59B148DEBE3D238B3343FF76AF23CE462C46E9336B5B03DC21CF1DBE7F345E658905A");
        string encrypted = Path.Combine(directory, "legacy.ccw");
        string restored = Path.Combine(directory, "restored.bin");
        await File.WriteAllBytesAsync(encrypted, container);

        await FileCipher.DecryptAsync(encrypted, restored, legacyKey);

        Assert.Equal("legacy CCW1 sample"u8.ToArray(), await File.ReadAllBytesAsync(restored));
    }


    [Theory]
    [MemberData(nameof(ModeSizes))]
    public async Task RoundTripsAllModesWithVersionedHeader(FileCipherAlgorithm algorithm, FileCipherMode mode, int length)
    {
        string source = Path.Combine(directory, "source.bin");
        string encrypted = Path.Combine(directory, "encrypted.ccw");
        string restored = Path.Combine(directory, "restored.bin");
        byte[] original = RandomNumberGenerator.GetBytes(length);
        await File.WriteAllBytesAsync(source, original);

        await FileCipher.EncryptAsync(source, encrypted, algorithm, mode, key);
        byte[] container = await File.ReadAllBytesAsync(encrypted);
        Assert.True(container.AsSpan(0, 4).SequenceEqual("CCW2"u8));
        Assert.Equal((byte)algorithm, container[4]);
        Assert.Equal((byte)mode, container[5]);
        int blockSize = algorithm == FileCipherAlgorithm.Rc5 ? 8 : 16;
        int ivSize = mode == FileCipherMode.Ecb ? 0 : blockSize;
        int deltaSize = mode == FileCipherMode.RandomDelta ? 8 : 0;
        Assert.Equal(22 + ivSize + deltaSize + ((length / blockSize) + 1) * blockSize + 32, container.Length);
        if (mode == FileCipherMode.RandomDelta)
        {
            Assert.Equal(1, container[22 + ivSize + deltaSize - 1] & 1);
        }

        await FileCipher.DecryptAsync(encrypted, restored, key);
        Assert.Equal(original, await File.ReadAllBytesAsync(restored));
    }

    [Theory]
    [InlineData(5)]  // Change CTR to CFB without changing the container length.
    [InlineData(6)]  // Change the salt.
    [InlineData(22)] // Change the counter IV.
    [InlineData(38)] // Change the ciphertext.
    [InlineData(-1)] // Change the tag.
    public async Task AuthenticatesTheVersionTwoHeaderAndCiphertext(int position)
    {
        string source = Path.Combine(directory, "source.bin");
        string encrypted = Path.Combine(directory, "encrypted.ccw");
        string restored = Path.Combine(directory, "restored.bin");
        await File.WriteAllBytesAsync(source, new byte[37]);
        await FileCipher.EncryptAsync(source, encrypted, FileCipherAlgorithm.Twofish, FileCipherMode.Ctr, key);
        byte[] bytes = await File.ReadAllBytesAsync(encrypted);
        bytes[position < 0 ? bytes.Length + position : position] ^= position == 5 ? (byte)2 : (byte)1;
        await File.WriteAllBytesAsync(encrypted, bytes);

        await Assert.ThrowsAsync<CryptographicException>(() => FileCipher.DecryptAsync(encrypted, restored, key));
        AssertNoOutput(restored);
    }


    [Theory]
    [InlineData(FileCipherAlgorithm.Rc5, 0)]
    [InlineData(FileCipherAlgorithm.Rc5, 7)]
    [InlineData(FileCipherAlgorithm.Rc5, 8)]
    [InlineData(FileCipherAlgorithm.Rc5, 9)]
    [InlineData(FileCipherAlgorithm.Rc5, 128 * 1024 + 3)]
    [InlineData(FileCipherAlgorithm.Twofish, 0)]
    [InlineData(FileCipherAlgorithm.Twofish, 15)]
    [InlineData(FileCipherAlgorithm.Twofish, 16)]
    [InlineData(FileCipherAlgorithm.Twofish, 17)]
    [InlineData(FileCipherAlgorithm.Twofish, 128 * 1024 + 3)]
    public async Task RestoresOriginalBytes(FileCipherAlgorithm algorithm, int length)
    {
        string source = Path.Combine(directory, "source.bin");
        string encrypted = Path.Combine(directory, "encrypted.ccw");
        string restored = Path.Combine(directory, "restored.bin");
        byte[] original = RandomNumberGenerator.GetBytes(length);
        await File.WriteAllBytesAsync(source, original);

        await FileCipher.EncryptAsync(source, encrypted, algorithm, key);
        await FileCipher.DecryptAsync(encrypted, restored, key);

        Assert.Equal(original, await File.ReadAllBytesAsync(restored));
        Assert.Equal(original, await File.ReadAllBytesAsync(source));
    }

    [Theory]
    [InlineData(FileCipherAlgorithm.Rc5)]
    [InlineData(FileCipherAlgorithm.Twofish)]
    public async Task EncryptingTwiceProducesDifferentFiles(FileCipherAlgorithm algorithm)
    {
        string source = Path.Combine(directory, "source.bin");
        string first = Path.Combine(directory, "first.ccw");
        string second = Path.Combine(directory, "second.ccw");
        await File.WriteAllBytesAsync(source, new byte[37]);

        await FileCipher.EncryptAsync(source, first, algorithm, key);
        await FileCipher.EncryptAsync(source, second, algorithm, key);

        byte[] firstBytes = await File.ReadAllBytesAsync(first);
        byte[] secondBytes = await File.ReadAllBytesAsync(second);
        Assert.False(firstBytes.AsSpan().SequenceEqual(secondBytes));
    }

    [Fact]
    public async Task RejectsWrongKeyWithoutPublishingPlaintext()
    {
        string encrypted = await CreateEncryptedFileAsync();
        string restored = Path.Combine(directory, "restored.bin");
        byte[] wrongKey = (byte[])key.Clone();
        wrongKey[0] ^= 1;

        await Assert.ThrowsAsync<CryptographicException>(() => FileCipher.DecryptAsync(encrypted, restored, wrongKey));

        AssertNoOutput(restored);
    }

    [Theory]
    [InlineData(5)]  // Salt.
    [InlineData(21)] // IV.
    [InlineData(37)] // Ciphertext.
    [InlineData(-1)] // Authentication tag.
    public async Task RejectsTamperingWithoutLeavingTemporaryFiles(int position)
    {
        string encrypted = await CreateEncryptedFileAsync();
        string restored = Path.Combine(directory, "restored.bin");
        byte[] bytes = await File.ReadAllBytesAsync(encrypted);
        int index = position < 0 ? bytes.Length + position : position;
        bytes[index] ^= 1;
        await File.WriteAllBytesAsync(encrypted, bytes);

        await Assert.ThrowsAsync<CryptographicException>(() => FileCipher.DecryptAsync(encrypted, restored, key));

        AssertNoOutput(restored);
    }

    [Fact]
    public async Task RejectsTruncatedFile()
    {
        string encrypted = await CreateEncryptedFileAsync();
        string restored = Path.Combine(directory, "restored.bin");
        byte[] bytes = await File.ReadAllBytesAsync(encrypted);
        await File.WriteAllBytesAsync(encrypted, bytes[..^1]);

        await Assert.ThrowsAsync<InvalidDataException>(() => FileCipher.DecryptAsync(encrypted, restored, key));

        AssertNoOutput(restored);
    }

    [Fact]
    public async Task PreservesExistingDestination()
    {
        string encrypted = await CreateEncryptedFileAsync();
        string restored = Path.Combine(directory, "restored.bin");
        byte[] existing = [1, 2, 3];
        await File.WriteAllBytesAsync(restored, existing);

        await Assert.ThrowsAsync<IOException>(() => FileCipher.DecryptAsync(encrypted, restored, key));

        Assert.Equal(existing, await File.ReadAllBytesAsync(restored));
        Assert.Empty(Directory.EnumerateFiles(directory, "*.tmp"));
    }

    [Fact]
    public async Task CancelsBeforeCreatingOutput()
    {
        string encrypted = await CreateEncryptedFileAsync();
        string restored = Path.Combine(directory, "restored.bin");

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            FileCipher.DecryptAsync(encrypted, restored, key, new CancellationToken(canceled: true)));

        AssertNoOutput(restored);
    }

    private async Task<string> CreateEncryptedFileAsync()
    {
        string source = Path.Combine(directory, "source.bin");
        string encrypted = Path.Combine(directory, "encrypted.ccw");
        await File.WriteAllBytesAsync(source, new byte[37]);
        await FileCipher.EncryptAsync(source, encrypted, FileCipherAlgorithm.Twofish, key);
        return encrypted;
    }

    private void AssertNoOutput(string path)
    {
        Assert.False(File.Exists(path));
        Assert.Empty(Directory.EnumerateFiles(directory, "*.tmp"));
    }

    public void Dispose()
    {
        Directory.Delete(directory, recursive: true);
    }
}
