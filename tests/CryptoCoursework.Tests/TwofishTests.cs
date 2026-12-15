using CryptoCoursework.Cryptography;

namespace CryptoCoursework.Tests;

public class TwofishTests
{
    // Twofish paper, Appendix A.1 and A.2.
    [Theory]
    [InlineData("00000000000000000000000000000000", "00000000000000000000000000000000", "9F589F5CF6122C32B6BFEC2F2AE8C35A")]
    [InlineData("0123456789ABCDEFFEDCBA98765432100011223344556677", "00000000000000000000000000000000", "CFD1D2E5A9BE9CDF501F13B892BD2248")]
    [InlineData("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF", "00000000000000000000000000000000", "37527BE0052334B89F0CFCCAE87CFA20")]
    [InlineData("9F589F5CF6122C32B6BFEC2F2AE8C35A", "D491DB16E7B1C39E86CB086B789F5419", "019F9809DE1711858FAAC3A3BA20FBC3")]
    [InlineData("88B2B2706B105E36B446BB6D731A1E88EFA71F788965BD44", "39DA69D6BA4997D585B6DC073CA341B2", "182B02D81497EA45F9DAACDC29193A65")]
    [InlineData("D43BB7556EA32E46F2A282B7D45B4E0D57FF739D4DC92C1BD7FC01700CC8216F", "90AFE91BB288544F2C32DC239B2635E6", "6CB4561C40BF0A9705931CB6D408E7FA")]
    public void MatchesPublishedVector(string keyHex, string plaintextHex, string ciphertextHex)
    {
        IBlockCipher cipher = new Twofish(Convert.FromHexString(keyHex));
        byte[] plaintext = Convert.FromHexString(plaintextHex);
        byte[] ciphertext = Convert.FromHexString(ciphertextHex);
        byte[] output = new byte[cipher.BlockSize];

        cipher.EncryptBlock(plaintext, output);
        Assert.Equal(ciphertext, output);

        cipher.DecryptBlock(ciphertext, output);
        Assert.Equal(plaintext, output);
    }

    [Fact]
    public void TransformsBlockInPlace()
    {
        IBlockCipher cipher = new Twofish(new byte[16]);
        byte[] block = Convert.FromHexString("9F589F5CF6122C32B6BFEC2F2AE8C35A");

        cipher.EncryptBlock(block, block);
        Assert.Equal("D491DB16E7B1C39E86CB086B789F5419", Convert.ToHexString(block));

        cipher.DecryptBlock(block, block);
        Assert.Equal("9F589F5CF6122C32B6BFEC2F2AE8C35A", Convert.ToHexString(block));
    }

    [Theory]
    [InlineData(0, 16)]
    [InlineData(15, 16)]
    [InlineData(17, 24)]
    [InlineData(25, 32)]
    public void PadsShorterKeysWithZeros(int keyLength, int paddedLength)
    {
        byte[] paddedKey = new byte[paddedLength];
        paddedKey.AsSpan(0, keyLength).Fill(0xA5);
        var shortKeyCipher = new Twofish(paddedKey.AsSpan(0, keyLength));
        var paddedKeyCipher = new Twofish(paddedKey);
        byte[] plaintext = new byte[16];
        byte[] expected = new byte[16];
        byte[] actual = new byte[16];

        paddedKeyCipher.EncryptBlock(plaintext, expected);
        shortKeyCipher.EncryptBlock(plaintext, actual);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(15, 16, "input")]
    [InlineData(17, 16, "input")]
    [InlineData(16, 15, "output")]
    [InlineData(16, 17, "output")]
    public void RejectsBuffersThatAreNotOneBlock(int inputLength, int outputLength, string parameter)
    {
        IBlockCipher cipher = new Twofish(new byte[16]);
        byte[] input = new byte[inputLength];
        byte[] output = new byte[outputLength];

        Assert.Throws<ArgumentException>(parameter, () => cipher.EncryptBlock(input, output));
        Assert.Throws<ArgumentException>(parameter, () => cipher.DecryptBlock(input, output));
    }

    [Fact]
    public void RejectsKeyLongerThan32Bytes()
    {
        Assert.Throws<ArgumentException>("key", () => new Twofish(new byte[33]));
    }
}
