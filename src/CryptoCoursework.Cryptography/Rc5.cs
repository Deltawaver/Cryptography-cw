using System.Buffers.Binary;
using System.Numerics;

namespace CryptoCoursework.Cryptography;

/// <summary>RC5 with 32-bit words and 12 rounds by default.</summary>
public sealed class Rc5 : IBlockCipher
{
    private const int WordSize = sizeof(uint);
    private const int RotationMask = (WordSize * 8) - 1;
    private const uint P32 = 0xB7E15163;
    private const uint Q32 = 0x9E3779B9;

    private readonly int rounds;
    private readonly uint[] subkeys;

    public Rc5(ReadOnlySpan<byte> key, int rounds = 12)
    {
        if (key.Length > 255)
        {
            throw new ArgumentException("An RC5 key must be at most 255 bytes.", nameof(key));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(rounds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(rounds, 255);

        this.rounds = rounds;
        subkeys = ExpandKey(key, rounds);
    }

    public int BlockSize => 2 * WordSize;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);

        unchecked
        {
            uint left = BinaryPrimitives.ReadUInt32LittleEndian(input) + subkeys[0];
            uint right = BinaryPrimitives.ReadUInt32LittleEndian(input[WordSize..]) + subkeys[1];

            for (int round = 1; round <= rounds; round++)
            {
                left = BitOperations.RotateLeft(left ^ right, (int)(right & RotationMask)) + subkeys[2 * round];
                right = BitOperations.RotateLeft(right ^ left, (int)(left & RotationMask)) + subkeys[2 * round + 1];
            }

            BinaryPrimitives.WriteUInt32LittleEndian(output, left);
            BinaryPrimitives.WriteUInt32LittleEndian(output[WordSize..], right);
        }
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);

        unchecked
        {
            uint left = BinaryPrimitives.ReadUInt32LittleEndian(input);
            uint right = BinaryPrimitives.ReadUInt32LittleEndian(input[WordSize..]);

            for (int round = rounds; round >= 1; round--)
            {
                right = BitOperations.RotateRight(right - subkeys[2 * round + 1], (int)(left & RotationMask)) ^ left;
                left = BitOperations.RotateRight(left - subkeys[2 * round], (int)(right & RotationMask)) ^ right;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(output, left - subkeys[0]);
            BinaryPrimitives.WriteUInt32LittleEndian(output[WordSize..], right - subkeys[1]);
        }
    }

    private void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSize)
        {
            throw new ArgumentException("The input must be exactly one RC5 block (8 bytes).", nameof(input));
        }

        if (output.Length != BlockSize)
        {
            throw new ArgumentException("The output must be exactly one RC5 block (8 bytes).", nameof(output));
        }
    }

    private static uint[] ExpandKey(ReadOnlySpan<byte> key, int rounds)
    {
        // Pack the key into little-endian words, padding the final word with zeros.
        int keyWordCount = Math.Max(1, (key.Length + WordSize - 1) / WordSize);
        Span<uint> keyWords = stackalloc uint[keyWordCount];
        keyWords.Clear();
        for (int index = 0; index < key.Length; index++)
        {
            keyWords[index / WordSize] |= (uint)key[index] << (8 * (index % WordSize));
        }

        uint[] expandedKey = new uint[2 * (rounds + 1)];
        unchecked
        {
            expandedKey[0] = P32;
            for (int index = 1; index < expandedKey.Length; index++)
            {
                expandedKey[index] = expandedKey[index - 1] + Q32;
            }

            int subkeyIndex = 0;
            int keyWordIndex = 0;
            uint a = 0;
            uint b = 0;
            int iterationCount = 3 * Math.Max(expandedKey.Length, keyWords.Length);
            for (int iteration = 0; iteration < iterationCount; iteration++)
            {
                a = BitOperations.RotateLeft(expandedKey[subkeyIndex] + a + b, 3);
                expandedKey[subkeyIndex] = a;

                uint sum = a + b;
                b = BitOperations.RotateLeft(keyWords[keyWordIndex] + sum, (int)(sum & RotationMask));
                keyWords[keyWordIndex] = b;

                subkeyIndex = (subkeyIndex + 1) % expandedKey.Length;
                keyWordIndex = (keyWordIndex + 1) % keyWords.Length;
            }
        }

        return expandedKey;
    }
}
