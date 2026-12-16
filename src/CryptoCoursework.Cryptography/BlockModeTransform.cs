namespace CryptoCoursework.Cryptography;

internal sealed class BlockModeTransform(
    IBlockCipher cipher, FileCipherMode mode, ReadOnlySpan<byte> iv, ulong counterStep = 1)
{
    private readonly byte[] state = iv.ToArray();
    private readonly byte[] work = new byte[cipher.BlockSize];

    public void Transform(ReadOnlySpan<byte> input, Span<byte> output, bool encrypt)
    {
        switch (mode)
        {
            case FileCipherMode.Ecb:
                if (encrypt)
                {
                    cipher.EncryptBlock(input, output);
                }
                else
                {
                    cipher.DecryptBlock(input, output);
                }
                break;
            case FileCipherMode.Cbc:
            case FileCipherMode.Pcbc:
                TransformChained(input, output, encrypt);
                break;
            case FileCipherMode.Cfb:
                cipher.EncryptBlock(state, work);
                Xor(input, work, output);
                if (encrypt)
                {
                    output.CopyTo(state);
                }
                else
                {
                    input.CopyTo(state);
                }
                break;
            case FileCipherMode.Ofb:
                cipher.EncryptBlock(state, state);
                Xor(input, state, output);
                break;
            case FileCipherMode.Ctr:
            case FileCipherMode.RandomDelta:
                cipher.EncryptBlock(state, work);
                Xor(input, work, output);
                AdvanceCounter();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(mode));
        }
    }

    private void TransformChained(ReadOnlySpan<byte> input, Span<byte> output, bool encrypt)
    {
        if (encrypt)
        {
            Xor(input, state, work);
            cipher.EncryptBlock(work, output);
        }
        else
        {
            cipher.DecryptBlock(input, work);
            Xor(work, state, output);
        }

        if (mode == FileCipherMode.Pcbc)
        {
            Xor(input, output, state);
        }
        else if (encrypt)
        {
            output.CopyTo(state);
        }
        else
        {
            input.CopyTo(state);
        }
    }

    private void AdvanceCounter()
    {
        // Treat the IV as an unsigned big-endian counter, with wrapping at the block width.
        ulong carry = counterStep;
        for (int index = state.Length - 1; index >= 0 && carry != 0; index--)
        {
            int sum = state[index] + (int)(carry & 0xFF);
            state[index] = (byte)(sum & 0xFF);
            carry = (carry >> 8) + (uint)(sum >> 8);
        }
    }

    private static void Xor(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> output)
    {
        for (int index = 0; index < output.Length; index++)
        {
            output[index] = (byte)(left[index] ^ right[index]);
        }
    }
}
