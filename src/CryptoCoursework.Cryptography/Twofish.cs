using System.Buffers.Binary;
using System.Numerics;

namespace CryptoCoursework.Cryptography;

/// <summary>Twofish with 16 rounds and 128-bit blocks.</summary>
public sealed class Twofish : IBlockCipher
{
    private const int Rounds = 16;
    private const int BlockBytes = 16;
    private const int RoundKeyOffset = 8;
    private const int ByteValues = 256;
    private const int MdsPolynomial = 0x169;
    private const int RsPolynomial = 0x14D;
    private const uint RepeatedByte = 0x01010101;

    private static readonly byte[][] Permutations =
    [
        BuildPermutation(
            [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
            [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
            [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
            [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10]),
        BuildPermutation(
            [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
            [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
            [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
            [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10])
    ];

    // The rows of q selections are indexed from the final substitution back to the input.
    private static ReadOnlySpan<byte> PermutationLayers =>
    [
        1, 0, 1, 0,
        0, 0, 1, 1,
        0, 1, 0, 1,
        1, 1, 0, 0,
        1, 0, 0, 1
    ];

    private static ReadOnlySpan<byte> MdsMatrix =>
    [
        0x01, 0xEF, 0x5B, 0x5B,
        0x5B, 0xEF, 0xEF, 0x01,
        0xEF, 0x5B, 0x01, 0xEF,
        0xEF, 0x01, 0xEF, 0x5B
    ];

    private static ReadOnlySpan<byte> RsMatrix =>
    [
        0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E,
        0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5,
        0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19,
        0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03
    ];

    private readonly uint[] subkeys = new uint[RoundKeyOffset + 2 * Rounds];
    private readonly uint[] keyedMdsColumns = new uint[4 * ByteValues];

    public Twofish(ReadOnlySpan<byte> key)
    {
        int paddedLength = key.Length switch
        {
            <= 16 => 16,
            <= 24 => 24,
            <= 32 => 32,
            _ => throw new ArgumentException("A Twofish key must be at most 32 bytes.", nameof(key))
        };

        Span<byte> paddedKey = stackalloc byte[paddedLength];
        key.CopyTo(paddedKey);
        paddedKey[key.Length..].Clear();

        int chunkCount = paddedLength / 8;
        Span<uint> evenWords = stackalloc uint[chunkCount];
        Span<uint> oddWords = stackalloc uint[chunkCount];
        Span<uint> sBoxKeys = stackalloc uint[chunkCount];
        for (int chunk = 0; chunk < chunkCount; chunk++)
        {
            ReadOnlySpan<byte> keyChunk = paddedKey.Slice(8 * chunk, 8);
            evenWords[chunk] = ReadWord(keyChunk, 0);
            oddWords[chunk] = ReadWord(keyChunk, 1);
            sBoxKeys[chunkCount - 1 - chunk] = EncodeRs(keyChunk);
        }

        for (int index = 0; index < subkeys.Length; index += 2)
        {
            uint a = H((uint)index * RepeatedByte, evenWords);
            uint b = BitOperations.RotateLeft(H((uint)(index + 1) * RepeatedByte, oddWords), 8);
            subkeys[index] = unchecked(a + b);
            subkeys[index + 1] = BitOperations.RotateLeft(unchecked(a + b + b), 9);
        }

        // Combine each keyed S-box with its column of the MDS matrix for reuse in every round.
        for (int column = 0; column < 4; column++)
        {
            for (int value = 0; value < ByteValues; value++)
            {
                keyedMdsColumns[column * ByteValues + value] =
                    MultiplyMdsColumn(Substitute(value, column, sBoxKeys), column);
            }
        }
    }

    public int BlockSize => BlockBytes;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);

        uint x0 = ReadWord(input, 0) ^ subkeys[0];
        uint x1 = ReadWord(input, 1) ^ subkeys[1];
        uint x2 = ReadWord(input, 2) ^ subkeys[2];
        uint x3 = ReadWord(input, 3) ^ subkeys[3];

        for (int round = 0; round < Rounds; round++)
        {
            var (f0, f1) = RoundFunction(x0, x1, round);
            (x0, x1, x2, x3) =
                (BitOperations.RotateRight(x2 ^ f0, 1), BitOperations.RotateLeft(x3, 1) ^ f1, x0, x1);
        }

        // Undo the final swap before output whitening.
        WriteWord(output, 0, x2 ^ subkeys[4]);
        WriteWord(output, 1, x3 ^ subkeys[5]);
        WriteWord(output, 2, x0 ^ subkeys[6]);
        WriteWord(output, 3, x1 ^ subkeys[7]);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);

        uint x2 = ReadWord(input, 0) ^ subkeys[4];
        uint x3 = ReadWord(input, 1) ^ subkeys[5];
        uint x0 = ReadWord(input, 2) ^ subkeys[6];
        uint x1 = ReadWord(input, 3) ^ subkeys[7];

        for (int round = Rounds - 1; round >= 0; round--)
        {
            var (f0, f1) = RoundFunction(x2, x3, round);
            (x0, x1, x2, x3) =
                (x2, x3, BitOperations.RotateLeft(x0, 1) ^ f0, BitOperations.RotateRight(x1 ^ f1, 1));
        }

        WriteWord(output, 0, x0 ^ subkeys[0]);
        WriteWord(output, 1, x1 ^ subkeys[1]);
        WriteWord(output, 2, x2 ^ subkeys[2]);
        WriteWord(output, 3, x3 ^ subkeys[3]);
    }

    private (uint, uint) RoundFunction(uint left, uint right, int round)
    {
        uint t0 = G(left);
        uint t1 = G(BitOperations.RotateLeft(right, 8));
        int index = RoundKeyOffset + 2 * round;

        return (unchecked(t0 + t1 + subkeys[index]), unchecked(t0 + t1 + t1 + subkeys[index + 1]));
    }

    private uint G(uint value)
    {
        return keyedMdsColumns[GetByte(value, 0)]
            ^ keyedMdsColumns[ByteValues + GetByte(value, 1)]
            ^ keyedMdsColumns[2 * ByteValues + GetByte(value, 2)]
            ^ keyedMdsColumns[3 * ByteValues + GetByte(value, 3)];
    }

    private static uint H(uint value, ReadOnlySpan<uint> keyWords)
    {
        uint result = 0;
        for (int column = 0; column < 4; column++)
        {
            int substituted = Substitute(GetByte(value, column), column, keyWords);
            result ^= MultiplyMdsColumn(substituted, column);
        }

        return result;
    }

    private static int Substitute(int value, int column, ReadOnlySpan<uint> keyWords)
    {
        for (int layer = keyWords.Length; layer >= 1; layer--)
        {
            int permutation = PermutationLayers[4 * layer + column];
            value = Permutations[permutation][value] ^ GetByte(keyWords[layer - 1], column);
        }

        return Permutations[PermutationLayers[column]][value];
    }

    private static uint MultiplyMdsColumn(int value, int column)
    {
        uint result = 0;
        for (int row = 0; row < 4; row++)
        {
            int product = MultiplyInField(value, MdsMatrix[4 * row + column], MdsPolynomial);
            result |= (uint)product << (8 * row);
        }

        return result;
    }

    private static uint EncodeRs(ReadOnlySpan<byte> keyChunk)
    {
        uint result = 0;
        for (int row = 0; row < 4; row++)
        {
            int sum = 0;
            for (int column = 0; column < keyChunk.Length; column++)
            {
                sum ^= MultiplyInField(keyChunk[column], RsMatrix[8 * row + column], RsPolynomial);
            }

            result |= (uint)sum << (8 * row);
        }

        return result;
    }

    private static int MultiplyInField(int value, int coefficient, int polynomial)
    {
        int product = 0;
        while (coefficient != 0)
        {
            if ((coefficient & 1) != 0)
            {
                product ^= value;
            }

            value <<= 1;
            if ((value & 0x100) != 0)
            {
                value ^= polynomial;
            }

            coefficient >>= 1;
        }

        return product;
    }

    private static byte[] BuildPermutation(ReadOnlySpan<byte> firstLeft, ReadOnlySpan<byte> firstRight,
        ReadOnlySpan<byte> secondLeft, ReadOnlySpan<byte> secondRight)
    {
        byte[] table = new byte[ByteValues];

        for (int value = 0; value < table.Length; value++)
        {
            int left = value >> 4;
            int right = value & 0xF;
            int a = firstLeft[left ^ right];
            int b = firstRight[MixNibbles(left, right)];
            table[value] = (byte)((secondRight[MixNibbles(a, b)] << 4) | secondLeft[a ^ b]);
        }

        return table;
    }

    private static int MixNibbles(int left, int right)
    {
        int rotatedRight = (right >> 1) | ((right & 1) << 3);
        return left ^ rotatedRight ^ ((left & 1) << 3);
    }

    private static int GetByte(uint word, int index) => (int)((word >> (8 * index)) & 0xFF);

    private static uint ReadWord(ReadOnlySpan<byte> bytes, int index) =>
        BinaryPrimitives.ReadUInt32LittleEndian(bytes[(index * sizeof(uint))..]);

    private static void WriteWord(Span<byte> bytes, int index, uint word) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes[(index * sizeof(uint))..], word);

    private static void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockBytes)
        {
            throw new ArgumentException("The input must be exactly one Twofish block (16 bytes).", nameof(input));
        }

        if (output.Length != BlockBytes)
        {
            throw new ArgumentException("The output must be exactly one Twofish block (16 bytes).", nameof(output));
        }
    }
}
