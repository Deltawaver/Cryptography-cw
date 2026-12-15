using System.Security.Cryptography;
using CryptoCoursework.Cryptography;

namespace CryptoCoursework.Tests;

public sealed class FileCipherTests : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("CryptoCoursework-").FullName;
    private readonly byte[] key = RandomNumberGenerator.GetBytes(FileCipher.KeySize);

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
