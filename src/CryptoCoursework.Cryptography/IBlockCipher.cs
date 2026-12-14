namespace CryptoCoursework.Cryptography;

/// <summary>
/// A symmetric cipher initialized with a key. Both buffers must be exactly
/// <see cref="BlockSize"/> bytes and may refer to the same block.
/// </summary>
public interface IBlockCipher
{
    /// <summary>Gets the block size in bytes.</summary>
    int BlockSize { get; }

    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);

    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
