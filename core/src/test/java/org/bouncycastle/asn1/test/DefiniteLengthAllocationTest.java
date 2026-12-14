package org.bouncycastle.asn1.test;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.util.io.Streams;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Regression coverage for the definite-length materialization allocation guard in
 * {@code DefiniteLengthInputStream.toByteArray()} (CVE-2026-14682). When {@code ASN1InputStream} wraps a raw
 * (non-array, non-file) stream, the per-object limit falls back to {@code Runtime.maxMemory}
 * ({@code StreamUtil.findLimit}), so allocating the full declared length up front let a short
 * crafted header - an OCTET STRING declaring a near-heap length with no body - drive an
 * OutOfMemoryError before any data was read (CWE-789). The buffer is now grown as bytes actually
 * arrive: a short input allocates only a bounded working buffer, a well-formed object still
 * materializes correctly, and a truncated object still fails with the established
 * "DEF length ... object truncated by ..." EOFException. The BIT STRING and BMPString primitives,
 * which do not read through toByteArray() in this version, are covered as well.
 */
public class DefiniteLengthAllocationTest
    extends SimpleTest
{
    private static final int BIT_STRING_TAG = 0x03;
    private static final int OCTET_STRING_TAG = 0x04;
    private static final int BMP_STRING_TAG = 0x1E;

    public String getName()
    {
        return "DefiniteLengthAllocation";
    }

    public void performTest()
        throws Exception
    {
        testDeclaredLengthNotAllocatedUpFront();
        testTruncatedObjectReportsExpectedMessage();
        testShortHeaderNearHeapLength();
        testBitStringDeclaredLengthNotAllocatedUpFront();
        testBitStringShortHeaderNearHeapLength();
        testBMPStringDeclaredLengthNotAllocatedUpFront();
        testBMPStringShortHeaderNearHeapLength();
        testReadLenBytesFully();
    }

    /**
     * A large declared length must not be requested (and therefore allocated) in a single up-front
     * read: the eager {@code new byte[length]} asked the stream for the whole declared length at
     * once, whereas the guard reads into a bounded, incrementally grown buffer.
     */
    private void testDeclaredLengthNotAllocatedUpFront()
        throws IOException
    {
        int declaredLength = 1 << 20;   // 1 MiB - comfortably past the bounded working buffer

        // OCTET STRING (tag 0x04), long-form length 0x100000, followed by a full body.
        byte[] input = new byte[5 + declaredLength];
        input[0] = (byte)0x04;
        input[1] = (byte)0x83;          // long form, 3 length octets
        input[2] = (byte)0x10;
        input[3] = (byte)0x00;
        input[4] = (byte)0x00;

        RecordingStream in = new RecordingStream(input);
        ASN1OctetString octets = (ASN1OctetString)new ASN1InputStream(in).readObject();

        isTrue("octet string did not materialize to the declared length",
            octets.getOctets().length == declaredLength);
        isTrue("first bulk read requested the full declared length (" + in.firstBulkReadLength + ")",
            in.firstBulkReadLength >= 0 && in.firstBulkReadLength < declaredLength);
    }

    /**
     * A definite-length object whose stream ends early still fails with the exact truncation
     * message the eager read produced (the message text is asserted elsewhere in the suite).
     */
    private void testTruncatedObjectReportsExpectedMessage()
    {
        int declaredLength = 1 << 20;
        int bodySupplied = 10;

        byte[] input = new byte[5 + bodySupplied];
        input[0] = (byte)0x04;
        input[1] = (byte)0x83;
        input[2] = (byte)0x10;
        input[3] = (byte)0x00;
        input[4] = (byte)0x00;

        try
        {
            new ASN1InputStream(new RecordingStream(input)).readObject();
            fail("no exception on truncated definite-length object");
        }
        catch (EOFException e)
        {
            String expected = "DEF length " + declaredLength + " object truncated by " + (declaredLength - bodySupplied);
            isTrue("unexpected truncation message: " + e.getMessage(), expected.equals(e.getMessage()));
        }
        catch (IOException e)
        {
            fail("unexpected exception: " + e);
        }
    }

    /**
     * A 6-byte OCTET STRING header over a raw stream declaring a near-heap length (just under the
     * Runtime.maxMemory fallback limit) with no body must fail with the truncation EOFException
     * rather than attempting a heap-sized allocation (OutOfMemoryError) before any data is read.
     */
    private void testShortHeaderNearHeapLength()
    {
        int declaredLength = nearHeapLength();

        // OCTET STRING (tag 0x04), long-form length with 4 length octets, no body.
        byte[] input = header(OCTET_STRING_TAG, declaredLength, 0);

        checkTruncated(input, declaredLength, declaredLength);
    }

    /**
     * BIT STRING content is materialized through its own reader in this version: a large declared
     * length must not be requested in a single up-front read either, and a well-formed value must
     * still round-trip.
     */
    private void testBitStringDeclaredLengthNotAllocatedUpFront()
        throws IOException
    {
        int declaredLength = 1 << 20;
        int dataLength = declaredLength - 1;   // first content octet carries the pad bits

        byte[] input = header(BIT_STRING_TAG, declaredLength, declaredLength);
        input[6] = 0;                           // no pad bits
        for (int i = 0; i != dataLength; i++)
        {
            input[7 + i] = (byte)i;
        }

        RecordingStream in = new RecordingStream(input);
        DERBitString bits = (DERBitString)new ASN1InputStream(in).readObject();

        byte[] data = bits.getBytes();
        isTrue("bit string did not materialize to the declared length", data.length == dataLength);
        for (int i = 0; i != dataLength; i++)
        {
            if (data[i] != (byte)i)
            {
                fail("bit string content corrupted at offset " + i);
            }
        }
        isTrue("bit string pad bits wrong", bits.getPadBits() == 0);
        isTrue("first bulk read requested the full declared BIT STRING length (" + in.firstBulkReadLength + ")",
            in.firstBulkReadLength >= 0 && in.firstBulkReadLength < dataLength);
    }

    /**
     * A BIT STRING header declaring a near-heap length followed only by the pad-bits octet must fail
     * with the truncation EOFException rather than attempting a heap-sized allocation.
     */
    private void testBitStringShortHeaderNearHeapLength()
    {
        int declaredLength = nearHeapLength();

        byte[] input = header(BIT_STRING_TAG, declaredLength, 1);   // pad-bits octet only

        checkTruncated(input, declaredLength, declaredLength - 1);
    }

    /**
     * BMPString content must be read (in bounded chunks) before the character array is sized, rather
     * than sizing a char[] from the declared length up front; a well-formed value must still decode.
     */
    private void testBMPStringDeclaredLengthNotAllocatedUpFront()
        throws IOException
    {
        int declaredLength = 1 << 20;
        int charCount = declaredLength / 2;

        byte[] input = header(BMP_STRING_TAG, declaredLength, declaredLength);
        for (int i = 0; i != charCount; i++)
        {
            char c = (char)(0x0400 + (i % 0x0100));
            input[6 + 2 * i] = (byte)(c >> 8);
            input[6 + 2 * i + 1] = (byte)c;
        }

        RecordingStream in = new RecordingStream(input);
        DERBMPString bmp = (DERBMPString)new ASN1InputStream(in).readObject();

        String s = bmp.getString();
        isTrue("BMPString did not materialize to the declared length", s.length() == charCount);
        for (int i = 0; i != charCount; i++)
        {
            if (s.charAt(i) != (char)(0x0400 + (i % 0x0100)))
            {
                fail("BMPString content corrupted at char " + i);
            }
        }
        isTrue("BMPString content was not read in bounded chunks before allocation (" + in.firstBulkReadLength + ")",
            in.firstBulkReadLength >= 0 && in.firstBulkReadLength < declaredLength);
    }

    /**
     * A 6-byte BMPString header declaring a near-heap length with no body must fail with the
     * truncation EOFException rather than attempting a heap-sized char[] allocation.
     */
    private void testBMPStringShortHeaderNearHeapLength()
    {
        int declaredLength = nearHeapLength() & ~1;   // even, so every octet belongs to a character

        byte[] input = header(BMP_STRING_TAG, declaredLength, 0);

        checkTruncated(input, declaredLength, declaredLength);
    }

    private void testReadLenBytesFully()
        throws IOException
    {
        byte[] data = new byte[100000];
        for (int i = 0; i != data.length; i++)
        {
            data[i] = (byte)(i * 7);
        }

        isTrue("readLenBytesFully content mismatch",
            areEqual(data, Streams.readLenBytesFully(new ByteArrayInputStream(data), data.length)));
        isTrue("readLenBytesFully zero length",
            Streams.readLenBytesFully(new ByteArrayInputStream(data), 0).length == 0);

        try
        {
            Streams.readLenBytesFully(new ByteArrayInputStream(new byte[10]), Integer.MAX_VALUE - 1);
            fail("no exception on short stream");
        }
        catch (EOFException e)
        {
            // expected - and no up-front allocation of the requested length
        }

        try
        {
            Streams.readLenBytesFully(new ByteArrayInputStream(data), -1);
            fail("no exception on negative length");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
    }

    private void checkTruncated(byte[] input, int declaredLength, int truncatedBy)
    {
        try
        {
            new ASN1InputStream(new RecordingStream(input)).readObject();
            fail("no exception on truncated near-heap definite-length object");
        }
        catch (EOFException e)
        {
            String expected = "DEF length " + declaredLength + " object truncated by " + truncatedBy;
            isTrue("unexpected truncation message: " + e.getMessage(), expected.equals(e.getMessage()));
        }
        catch (IOException e)
        {
            fail("unexpected exception: " + e);
        }
    }

    /**
     * A length just under the limit ASN1InputStream applies to a raw stream (the Runtime.maxMemory
     * fallback of StreamUtil.findLimit).
     */
    private static int nearHeapLength()
    {
        return (int)Math.min(Runtime.getRuntime().maxMemory() - 1, (long)Integer.MAX_VALUE - 1);
    }

    /**
     * Tag, long-form length with 4 length octets, then room for contentSupplied content octets.
     */
    private static byte[] header(int tag, int declaredLength, int contentSupplied)
    {
        byte[] input = new byte[6 + contentSupplied];
        input[0] = (byte)tag;
        input[1] = (byte)0x84;
        input[2] = (byte)(declaredLength >>> 24);
        input[3] = (byte)(declaredLength >>> 16);
        input[4] = (byte)(declaredLength >>> 8);
        input[5] = (byte)declaredLength;
        return input;
    }

    private void isTrue(String message, boolean condition)
    {
        if (!condition)
        {
            fail(message);
        }
    }

    /**
     * A generic InputStream (so StreamUtil.findLimit takes the Runtime.maxMemory fallback) that
     * records the size of the first bulk read(byte[], int, int) request.
     */
    private static final class RecordingStream
        extends InputStream
    {
        private final byte[] data;
        private int pos = 0;
        int firstBulkReadLength = -1;

        RecordingStream(byte[] data)
        {
            this.data = data;
        }

        public int read()
        {
            return pos < data.length ? (data[pos++] & 0xFF) : -1;
        }

        public int read(byte[] buf, int off, int len)
        {
            if (firstBulkReadLength < 0)
            {
                firstBulkReadLength = len;
            }
            if (pos >= data.length)
            {
                return -1;
            }
            int n = Math.min(len, data.length - pos);
            System.arraycopy(data, pos, buf, off, n);
            pos += n;
            return n;
        }
    }

    public static void main(String[] args)
    {
        runTest(new DefiniteLengthAllocationTest());
    }
}
