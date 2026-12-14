using CryptoCoursework.Cryptography;

namespace CryptoCoursework.Tests;

public class Rc5Tests
{
    // RFC 2040 §9.3. With a zero IV, the first CBC block equals raw block encryption.
    [Theory]
    [InlineData(0, "00", "0000000000000000", "7A7BBA4D79111D1E")]
    [InlineData(1, "11", "0000000000000000", "2F759FE7AD86A378")]
    [InlineData(8, "01020304", "FFFFFFFFFFFFFFFF", "8285E7C1B5BC7402")]
    [InlineData(12, "0102030405", "FFFFFFFFFFFFFFFF", "97E0787837ED317F")]
    [InlineData(16, "01020304", "FFFFFFFFFFFFFFFF", "CF270EF9717FF7C4")]
    public void MatchesPublishedVector(int rounds, string keyHex, string plaintextHex, string ciphertextHex)
    {
        IBlockCipher cipher = new Rc5(Convert.FromHexString(keyHex), rounds);
        byte[] plaintext = Convert.FromHexString(plaintextHex);
        byte[] ciphertext = Convert.FromHexString(ciphertextHex);
        byte[] output = new byte[cipher.BlockSize];

        cipher.EncryptBlock(plaintext, output);
        Assert.Equal(ciphertext, output);

        cipher.DecryptBlock(ciphertext, output);
        Assert.Equal(plaintext, output);
    }

    [Fact]
    public void TransformsBlockInPlaceWithDefaultRounds()
    {
        IBlockCipher cipher = new Rc5(Convert.FromHexString("0102030405"));
        byte[] block = Convert.FromHexString("FFFFFFFFFFFFFFFF");

        cipher.EncryptBlock(block, block);
        Assert.Equal("97E0787837ED317F", Convert.ToHexString(block));

        cipher.DecryptBlock(block, block);
        Assert.Equal("FFFFFFFFFFFFFFFF", Convert.ToHexString(block));
    }

    [Theory]
    [InlineData(7, 8, "input")]
    [InlineData(9, 8, "input")]
    [InlineData(8, 7, "output")]
    [InlineData(8, 9, "output")]
    public void RejectsBuffersThatAreNotOneBlock(int inputLength, int outputLength, string parameter)
    {
        IBlockCipher cipher = new Rc5(new byte[16]);
        byte[] input = new byte[inputLength];
        byte[] output = new byte[outputLength];

        Assert.Throws<ArgumentException>(parameter, () => cipher.EncryptBlock(input, output));
        Assert.Throws<ArgumentException>(parameter, () => cipher.DecryptBlock(input, output));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(256)]
    public void RejectsRoundCountOutsideRange(int rounds)
    {
        Assert.Throws<ArgumentOutOfRangeException>("rounds", () => new Rc5(new byte[16], rounds));
    }

    [Fact]
    public void RejectsKeyLongerThan255Bytes()
    {
        Assert.Throws<ArgumentException>("key", () => new Rc5(new byte[256]));
    }
}
