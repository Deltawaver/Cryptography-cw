using System.Security.Cryptography;
using CryptoCoursework.Cryptography;

namespace CryptoCoursework.Tests;

public sealed class BlockModeTests
{
    private const string Key = "2B7E151628AED2A6ABF7158809CF4F3C";
    private const string Plaintext = "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51";
    private const string Iv = "000102030405060708090A0B0C0D0E0F";
    private const string Counter = "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF";

    [Theory]
    // NIST SP 800-38A, Appendix F. First two AES-128 blocks of each example.
    [InlineData(FileCipherMode.Ecb, "", "3AD77BB40D7A3660A89ECAF32466EF97F5D3D58503B9699DE785895A96FDBAAF")]
    [InlineData(FileCipherMode.Cbc, Iv, "7649ABAC8119B246CEE98E9B12E9197D5086CB9B507219EE95DB113A917678B2")]
    [InlineData(FileCipherMode.Cfb, Iv, "3B3FD92EB72DAD20333449F8E83CFB4AC8A64537A0B3A93FCDE3CDAD9F1CE58B")]
    [InlineData(FileCipherMode.Ofb, Iv, "3B3FD92EB72DAD20333449F8E83CFB4A7789508D16918F03F53C52DAC54ED825")]
    [InlineData(FileCipherMode.Ctr, Counter, "874D6191B620E3261BEF6864990DB6CE9806F66B7970FDFF8617187BB9FFFDFF")]
    public void MatchesNistVectors(FileCipherMode mode, string ivHex, string ciphertext)
    {
        using var cipher = new AesTestCipher();
        byte[] iv = Convert.FromHexString(ivHex);
        byte[] plain = Convert.FromHexString(Plaintext);
        byte[] encrypted = Convert.FromHexString(ciphertext);

        Assert.Equal(encrypted, Transform(cipher, mode, iv, plain, encrypt: true));
        Assert.Equal(plain, Transform(cipher, mode, iv, encrypted, encrypt: false));
    }

    [Fact]
    public void PcbcFeedsBackBothPlaintextAndCiphertext()
    {
        using var cipher = new AesTestCipher();
        byte[] iv = Convert.FromHexString(Iv);
        byte[] plain = Convert.FromHexString(Plaintext);
        byte[] expected = new byte[plain.Length];
        byte[] secondInput = new byte[16];

        cipher.EncryptBlock(Xor(plain.AsSpan(0, 16), iv), expected.AsSpan(0, 16));
        for (int i = 0; i < secondInput.Length; i++)
        {
            secondInput[i] = (byte)(plain[i + 16] ^ plain[i] ^ expected[i]);
        }

        cipher.EncryptBlock(secondInput, expected.AsSpan(16));

        Assert.Equal(expected, Transform(cipher, FileCipherMode.Pcbc, iv, plain, encrypt: true));
        Assert.Equal(plain, Transform(cipher, FileCipherMode.Pcbc, iv, expected, encrypt: false));
    }

    [Fact]
    public void RandomDeltaAdvancesByItsStepAcrossTheCounterBoundary()
    {
        using var cipher = new AesTestCipher();
        byte[] iv = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE");
        byte[] plain = Convert.FromHexString(Plaintext);
        byte[] expected = new byte[plain.Length];
        byte[] secondCounter = Convert.FromHexString("0000000000000000FFFFFFFFFFFFFFFD");

        cipher.EncryptBlock(iv, expected.AsSpan(0, 16));
        cipher.EncryptBlock(secondCounter, expected.AsSpan(16));
        expected = Xor(expected, plain);

        Assert.Equal(expected, Transform(cipher, FileCipherMode.RandomDelta, iv, plain, encrypt: true, ulong.MaxValue));
        Assert.Equal(plain, Transform(cipher, FileCipherMode.RandomDelta, iv, expected, encrypt: false, ulong.MaxValue));
    }

    private static byte[] Transform(IBlockCipher cipher, FileCipherMode mode, byte[] iv, byte[] input, bool encrypt,
        ulong step = 1)
    {
        var transform = new BlockModeTransform(cipher, mode, iv, step);
        byte[] result = new byte[input.Length];
        for (int offset = 0; offset < input.Length; offset += cipher.BlockSize)
        {
            transform.Transform(input.AsSpan(offset, cipher.BlockSize), result.AsSpan(offset, cipher.BlockSize), encrypt);
        }

        return result;
    }

    private static byte[] Xor(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        byte[] result = new byte[left.Length];
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = (byte)(left[i] ^ right[i]);
        }

        return result;
    }

    private sealed class AesTestCipher : IBlockCipher, IDisposable
    {
        private readonly Aes aes = Aes.Create();

        public AesTestCipher() => aes.Key = Convert.FromHexString(Key);

        public int BlockSize => 16;

        public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            aes.EncryptEcb(input, output, PaddingMode.None);

        public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output) =>
            aes.DecryptEcb(input, output, PaddingMode.None);

        public void Dispose() => aes.Dispose();
    }
}
