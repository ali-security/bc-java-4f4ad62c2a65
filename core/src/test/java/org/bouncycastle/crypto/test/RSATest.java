package org.bouncycastle.crypto.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricBlockCipher;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.encodings.OAEPEncoding;
import org.bouncycastle.crypto.encodings.PKCS1Encoding;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

public class RSATest
    extends SimpleTest
{
    static BigInteger  mod = new BigInteger("b259d2d6e627a768c94be36164c2d9fc79d97aab9253140e5bf17751197731d6f7540d2509e7b9ffee0a70a6e26d56e92d2edd7f85aba85600b69089f35f6bdbf3c298e05842535d9f064e6b0391cb7d306e0a2d20c4dfb4e7b49a9640bdea26c10ad69c3f05007ce2513cee44cfe01998e62b6c3637d3fc0391079b26ee36d5", 16);
    static BigInteger  pubExp = new BigInteger("11", 16);
    static BigInteger  privExp = new BigInteger("92e08f83cc9920746989ca5034dcb384a094fb9c5a6288fcc4304424ab8f56388f72652d8fafc65a4b9020896f2cde297080f2a540e7b7ce5af0b3446e1258d1dd7f245cf54124b4c6e17da21b90a0ebd22605e6f45c9f136d7a13eaac1c0f7487de8bd6d924972408ebb58af71e76fd7b012a8d0e165f3ae2e5077a8648e619", 16);
    static BigInteger  p = new BigInteger("f75e80839b9b9379f1cf1128f321639757dba514642c206bbbd99f9a4846208b3e93fbbe5e0527cc59b1d4b929d9555853004c7c8b30ee6a213c3d1bb7415d03", 16);
    static BigInteger  q = new BigInteger("b892d9ebdbfc37e397256dd8a5d3123534d1f03726284743ddc6be3a709edb696fc40c7d902ed804c6eee730eee3d5b20bf6bd8d87a296813c87d3b3cc9d7947", 16);
    static BigInteger  pExp = new BigInteger("1d1a2d3ca8e52068b3094d501c9a842fec37f54db16e9a67070a8b3f53cc03d4257ad252a1a640eadd603724d7bf3737914b544ae332eedf4f34436cac25ceb5", 16);
    static BigInteger  qExp = new BigInteger("6c929e4e81672fef49d9c825163fec97c4b7ba7acb26c0824638ac22605d7201c94625770984f78a56e6e25904fe7db407099cad9b14588841b94f5ab498dded", 16);
    static BigInteger  crtCoef = new BigInteger("dae7651ee69ad1d081ec5e7188ae126f6004ff39556bde90e0b870962fa7b926d070686d8244fe5a9aa709a95686a104614834b0ada4b10f53197a5cb4c97339", 16);

    static String input = "4e6f77206973207468652074696d6520666f7220616c6c20676f6f64206d656e";

    //
    // to check that we handling byte extension by big number correctly.
    //
    static String edgeInput = "ff6f77206973207468652074696d6520666f7220616c6c20676f6f64206d656e";
    
    static byte[] oversizedSig = Hex.decode("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff004e6f77206973207468652074696d6520666f7220616c6c20676f6f64206d656e");
    static byte[] dudBlock = Hex.decode("000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff004e6f77206973207468652074696d6520666f7220616c6c20676f6f64206d656e");
    static byte[] truncatedDataBlock = Hex.decode("0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff004e6f77206973207468652074696d6520666f7220616c6c20676f6f64206d656e");
    static byte[] incorrectPadding = Hex.decode("0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4e6f77206973207468652074696d6520666f7220616c6c20676f6f64206d656e");
    static byte[] missingDataBlock = Hex.decode("0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    public String getName()
    {
        return "RSA";
    }

    private void testStrictPKCS1Length(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        AsymmetricBlockCipher   eng = new RSAEngine();

        eng.init(true, privParameters);
        
        byte[] data = null;
        
        try
        {
            data = eng.processBlock(oversizedSig, 0, oversizedSig.length);
        }
        catch (Exception e)
        {
            fail("RSA: failed - exception " + e.toString(), e);
        }
        
        eng = new PKCS1Encoding(eng);
        
        eng.init(false, pubParameters);
        
        try
        {
            data = eng.processBlock(data, 0, data.length);
            
            fail("oversized signature block not recognised");
        }
        catch (InvalidCipherTextException e)
        {
            if (!e.getMessage().equals("block incorrect size"))
            {
                fail("RSA: failed - exception " + e.toString(), e);
            }
        }
        
        //System.setProperty(PKCS1Encoding.STRICT_LENGTH_ENABLED_PROPERTY, "false");
        
        System.getProperties().put(PKCS1Encoding.STRICT_LENGTH_ENABLED_PROPERTY, "false");
        eng = new PKCS1Encoding(new RSAEngine());
        
        eng.init(false, pubParameters);
        
        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (InvalidCipherTextException e)
        {
            fail("RSA: failed - exception " + e.toString(), e);
        }
        
        System.getProperties().remove(PKCS1Encoding.STRICT_LENGTH_ENABLED_PROPERTY);
    }
        
    private void testTruncatedPKCS1Block(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        checkForPKCS1Exception(pubParameters, privParameters, truncatedDataBlock, "block incorrect");
    }

    private void testDudPKCS1Block(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        checkForPKCS1Exception(pubParameters, privParameters, dudBlock, "block incorrect");
    }

    private void testWrongPaddingPKCS1Block(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        checkForPKCS1Exception(pubParameters, privParameters, incorrectPadding, "block incorrect");
    }

    private void testMissingDataPKCS1Block(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        checkForPKCS1Exception(pubParameters, privParameters, missingDataBlock, "block incorrect");
    }

    private void checkForPKCS1Exception(RSAKeyParameters pubParameters, RSAKeyParameters privParameters, byte[] inputData, String expectedMessage)
    {
        AsymmetricBlockCipher   eng = new RSAEngine();

        eng.init(true, privParameters);
        
        byte[] data = null;
        
        try
        {
            data = eng.processBlock(inputData, 0, inputData.length);
        }
        catch (Exception e)
        {
            fail("RSA: failed - exception " + e.toString(), e);
        }
        
        eng = new PKCS1Encoding(eng);
        
        eng.init(false, pubParameters);
        
        try
        {
            data = eng.processBlock(data, 0, data.length);
            
            fail("missing data block not recognised");
        }
        catch (InvalidCipherTextException e)
        {
            if (!e.getMessage().equals(expectedMessage))
            {
                fail("RSA: failed - exception " + e.toString(), e);
            }
        }
    }

    /**
     * Build a PKCS#1 v1.5 type 2 (encryption) block of the full modulus length: 0x00 || 0x02 || PS || 0x00 || M,
     * where PS is padLen non-zero bytes.
     */
    private static byte[] createType2Block(int blockLength, int padLen, byte[] message)
    {
        byte[] block = new byte[blockLength];

        block[0] = 0x00;
        block[1] = 0x02;
        for (int i = 0; i != padLen; i++)
        {
            block[2 + i] = (byte)(0x11 + (i % 0xe0));       // non-zero padding
        }
        block[2 + padLen] = 0x00;
        System.arraycopy(message, 0, block, 3 + padLen, message.length);

        return block;
    }

    private static byte[] rawEncrypt(RSAKeyParameters pubParameters, byte[] block)
    {
        AsymmetricBlockCipher eng = new RSAEngine();

        eng.init(true, pubParameters);

        try
        {
            return eng.processBlock(block, 0, block.length);
        }
        catch (InvalidCipherTextException e)
        {
            throw new IllegalStateException("raw RSA encryption failed: " + e.getMessage());
        }
    }

    private static byte[] createMessage(int length, int seed)
    {
        byte[] message = new byte[length];
        for (int i = 0; i != message.length; i++)
        {
            message[i] = (byte)(seed + i);
        }
        return message;
    }

    private byte[] fixedLengthDecrypt(RSAKeyParameters privParameters, byte[] fallback, byte[] cipherText)
    {
        PKCS1Encoding eng = new PKCS1Encoding(new RSAEngine(), fallback);

        eng.init(false, new ParametersWithRandom(privParameters, new SecureRandom()));

        try
        {
            return eng.processBlock(cipherText, 0, cipherText.length);
        }
        catch (Exception e)
        {
            fail("RSA: fixed length decryption threw exception " + e.toString(), e);
            return null;
        }
    }

    /*
     * CVE-2024-30171: the fixed length (implicit rejection) decoding must enforce the full PKCS#1 v1.5
     * format - including the minimum of 8 padding bytes - and must return the fallback, rather than the
     * decrypted data, for any malformed block.
     */
    private void testFixedLengthPKCS1ShortPadding(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        int blockLength = (mod.bitLength() + 7) / 8;

        // padding string shorter than the 8 bytes required by PKCS#1 v1.5
        for (int padLen = 0; padLen < 8; padLen++)
        {
            byte[] message = createMessage(blockLength - 3 - padLen, padLen);
            byte[] fallback = createMessage(message.length, 0x80 + padLen);

            byte[] cipherText = rawEncrypt(pubParameters, createType2Block(blockLength, padLen, message));
            byte[] result = fixedLengthDecrypt(privParameters, fallback, cipherText);

            isTrue("short padding (" + padLen + ") accepted by fixed length PKCS1 decoding", Arrays.areEqual(fallback, result));

            // the variable length decoding must reject it too
            checkPKCS1DecryptionFailure(privParameters, cipherText);
        }

        // minimum (8 bytes) padding is accepted
        byte[] message = createMessage(blockLength - 3 - 8, 0x20);
        byte[] fallback = createMessage(message.length, 0xa0);

        byte[] cipherText = rawEncrypt(pubParameters, createType2Block(blockLength, 8, message));

        isTrue("minimum padding rejected by fixed length PKCS1 decoding",
            Arrays.areEqual(message, fixedLengthDecrypt(privParameters, fallback, cipherText)));
    }

    private void testFixedLengthPKCS1BadEncodings(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        int blockLength = (mod.bitLength() + 7) / 8;
        byte[] message = createMessage(48, 0x03);
        byte[] fallback = createMessage(48, 0x60);
        int padLen = blockLength - 3 - message.length;

        byte[] good = createType2Block(blockLength, padLen, message);

        isTrue("valid block not decoded by fixed length PKCS1 decoding",
            Arrays.areEqual(message, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, good))));

        // wrong block type
        byte[] block = Arrays.clone(good);
        block[1] = 0x01;
        isTrue("block type 1 accepted by fixed length PKCS1 decoding",
            Arrays.areEqual(fallback, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, block))));

        // non-zero leading byte (block is too long)
        block = Arrays.clone(good);
        block[0] = 0x01;
        isTrue("non-zero leading byte accepted by fixed length PKCS1 decoding",
            Arrays.areEqual(fallback, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, block))));

        // zero byte inside the padding string
        block = Arrays.clone(good);
        block[2 + padLen / 2] = 0x00;
        isTrue("zero padding byte accepted by fixed length PKCS1 decoding",
            Arrays.areEqual(fallback, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, block))));

        // missing zero separator before the message
        block = Arrays.clone(good);
        block[2 + padLen] = 0x5a;
        isTrue("missing separator accepted by fixed length PKCS1 decoding",
            Arrays.areEqual(fallback, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, block))));

        // message of a different length than expected
        byte[] shortMessage = createMessage(47, 0x03);
        block = createType2Block(blockLength, blockLength - 3 - shortMessage.length, shortMessage);
        isTrue("wrong message length accepted by fixed length PKCS1 decoding",
            Arrays.areEqual(fallback, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, block))));

        // two leading zero bytes (block is too short)
        block = new byte[blockLength];
        System.arraycopy(good, 0, block, 1, blockLength - 1);
        isTrue("short block accepted by fixed length PKCS1 decoding",
            Arrays.areEqual(fallback, fixedLengthDecrypt(privParameters, fallback, rawEncrypt(pubParameters, block))));
    }

    private void checkPKCS1DecryptionFailure(RSAKeyParameters privParameters, byte[] cipherText)
    {
        AsymmetricBlockCipher eng = new PKCS1Encoding(new RSAEngine());

        eng.init(false, privParameters);

        try
        {
            eng.processBlock(cipherText, 0, cipherText.length);

            fail("bad PKCS1 block not recognised");
        }
        catch (InvalidCipherTextException e)
        {
            isTrue("RSA: wrong exception message " + e.getMessage(), "block incorrect".equals(e.getMessage()));
        }
    }

    private void isTrue(String message, boolean condition)
    {
        if (!condition)
        {
            fail(message);
        }
    }

    private void testKeyParameterValidation()
    {
        BigInteger one = BigInteger.valueOf(1);

        // an even public exponent can never be coprime to phi(n)
        try
        {
            new RSAKeyParameters(false, mod, pubExp.add(one));
            fail("even public exponent not rejected");
        }
        catch (IllegalArgumentException e)
        {
            isTrue("RSA: wrong exception message " + e.getMessage(), "RSA publicExponent is even".equals(e.getMessage()));
        }

        // an even modulus is trivially factored, for public and private keys alike
        BigInteger evenMod = mod.shiftLeft(1);
        try
        {
            new RSAKeyParameters(false, evenMod, pubExp);
            fail("even public modulus not rejected");
        }
        catch (IllegalArgumentException e)
        {
            isTrue("RSA: wrong exception message " + e.getMessage(), "RSA modulus is even".equals(e.getMessage()));
        }

        try
        {
            new RSAKeyParameters(true, evenMod, privExp);
            fail("even private modulus not rejected");
        }
        catch (IllegalArgumentException e)
        {
            isTrue("RSA: wrong exception message " + e.getMessage(), "RSA modulus is even".equals(e.getMessage()));
        }

        // an (odd) modulus with a small prime factor is equally weak
        BigInteger[] smallPrimes = new BigInteger[]{ BigInteger.valueOf(3), BigInteger.valueOf(5), BigInteger.valueOf(743) };
        for (int i = 0; i != smallPrimes.length; i++)
        {
            BigInteger weakMod = mod.multiply(smallPrimes[i]);
            try
            {
                new RSAKeyParameters(false, weakMod, pubExp);
                fail("public modulus with small factor " + smallPrimes[i] + " not rejected");
            }
            catch (IllegalArgumentException e)
            {
                isTrue("RSA: wrong exception message " + e.getMessage(), "RSA modulus has a small prime factor".equals(e.getMessage()));
            }

            try
            {
                new RSAPrivateCrtKeyParameters(weakMod, pubExp, privExp, p, q, pExp, qExp, crtCoef);
                fail("private modulus with small factor " + smallPrimes[i] + " not rejected");
            }
            catch (IllegalArgumentException e)
            {
                isTrue("RSA: wrong exception message " + e.getMessage(), "RSA modulus has a small prime factor".equals(e.getMessage()));
            }
        }

        // well-formed keys are still accepted, and only the public exponent is parity checked
        new RSAKeyParameters(false, mod, pubExp);
        new RSAKeyParameters(true, mod, privExp);
        new RSAKeyParameters(true, mod, privExp.add(one));
        new RSAPrivateCrtKeyParameters(mod, pubExp, privExp, p, q, pExp, qExp, crtCoef);
    }

    private void testOAEP(RSAKeyParameters pubParameters, RSAKeyParameters privParameters)
    {
        //
        // OAEP - public encrypt, private decrypt
        //
        AsymmetricBlockCipher eng = new OAEPEncoding(new RSAEngine());
        byte[] data = Hex.decode(input);

        eng.init(true, pubParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, privParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!input.equals(new String(Hex.encode(data))))
        {
            fail("failed OAEP Test");
        }
    }

    private void zeroBlockTest(CipherParameters encParameters, CipherParameters decParameters)
    {
        AsymmetricBlockCipher eng = new PKCS1Encoding(new RSAEngine());

        eng.init(true, encParameters);

        if (eng.getOutputBlockSize() != ((PKCS1Encoding)eng).getUnderlyingCipher().getOutputBlockSize())
        {
            fail("PKCS1 output block size incorrect");
        }

        byte[] zero = new byte[0];
        byte[] data = null;

        try
        {
            data = eng.processBlock(zero, 0, zero.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, decParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!Arrays.areEqual(zero, data))
        {
            fail("failed PKCS1 zero Test");
        }
    }

    public void performTest()
    {
        RSAKeyParameters    pubParameters = new RSAKeyParameters(false, mod, pubExp);
        RSAKeyParameters    privParameters = new RSAPrivateCrtKeyParameters(mod, pubExp, privExp, p, q, pExp, qExp, crtCoef);
        byte[]              data = Hex.decode(edgeInput);

        //
        // RAW
        //
        AsymmetricBlockCipher   eng = new RSAEngine();

        eng.init(true, pubParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("RSA: failed - exception " + e.toString(), e);
        }

        eng.init(false, privParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!edgeInput.equals(new String(Hex.encode(data))))
        {
            fail("failed RAW edge Test");
        }

        data = Hex.decode(input);

        eng.init(true, pubParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, privParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!input.equals(new String(Hex.encode(data))))
        {
            fail("failed RAW Test");
        }

        //
        // PKCS1 - public encrypt, private decrypt
        //
        eng = new PKCS1Encoding(eng);

        eng.init(true, pubParameters);
        
        if (eng.getOutputBlockSize() != ((PKCS1Encoding)eng).getUnderlyingCipher().getOutputBlockSize())
        {
            fail("PKCS1 output block size incorrect");
        }

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, privParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!input.equals(new String(Hex.encode(data))))
        {
            fail("failed PKCS1 public/private Test");
        }

        //
        // PKCS1 - private encrypt, public decrypt
        //
        eng = new PKCS1Encoding(((PKCS1Encoding)eng).getUnderlyingCipher());

        eng.init(true, privParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, pubParameters);

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!input.equals(new String(Hex.encode(data))))
        {
            fail("failed PKCS1 private/public Test");
        }

        zeroBlockTest(pubParameters, privParameters);
        zeroBlockTest(privParameters, pubParameters);

        //
        // key generation test
        //
        RSAKeyPairGenerator  pGen = new RSAKeyPairGenerator();
        RSAKeyGenerationParameters  genParam = new RSAKeyGenerationParameters(
                                            BigInteger.valueOf(0x11), new SecureRandom(), 768, 25);

        pGen.init(genParam);

        AsymmetricCipherKeyPair  pair = pGen.generateKeyPair();
        
        eng = new RSAEngine();

        if (((RSAKeyParameters)pair.getPublic()).getModulus().bitLength() < 768)
        {
            fail("failed key generation (768) length test");
        }

        eng.init(true, pair.getPublic());

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, pair.getPrivate());

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!input.equals(new String(Hex.encode(data))))
        {
            fail("failed key generation (768) Test");
        }

        genParam = new RSAKeyGenerationParameters(BigInteger.valueOf(0x11), new SecureRandom(), 1024, 25);

        pGen.init(genParam);
        pair = pGen.generateKeyPair();

        eng.init(true, pair.getPublic());

        if (((RSAKeyParameters)pair.getPublic()).getModulus().bitLength() < 1024)
        {
            fail("failed key generation (1024) length test");
        }

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        eng.init(false, pair.getPrivate());

        try
        {
            data = eng.processBlock(data, 0, data.length);
        }
        catch (Exception e)
        {
            fail("failed - exception " + e.toString(), e);
        }

        if (!input.equals(new String(Hex.encode(data))))
        {
            fail("failed key generation (1024) test");
        }

        genParam = new RSAKeyGenerationParameters(
            BigInteger.valueOf(0x11), new SecureRandom(), 128, 25);
        pGen.init(genParam);

        for (int i = 0; i < 100; ++i)
        {
            pair = pGen.generateKeyPair();
            RSAPrivateCrtKeyParameters privKey = (RSAPrivateCrtKeyParameters) pair.getPrivate();
            BigInteger pqDiff = privKey.getP().subtract(privKey.getQ()).abs();

            if (pqDiff.bitLength() < 42)
            {
                fail("P and Q too close in RSA key pair");
            }
        }
        
        testOAEP(pubParameters, privParameters);
        testStrictPKCS1Length(pubParameters, privParameters);
        testDudPKCS1Block(pubParameters, privParameters);
        testMissingDataPKCS1Block(pubParameters, privParameters);
        testTruncatedPKCS1Block(pubParameters, privParameters);
        testWrongPaddingPKCS1Block(pubParameters, privParameters);
        testFixedLengthPKCS1ShortPadding(pubParameters, privParameters);
        testFixedLengthPKCS1BadEncodings(pubParameters, privParameters);
        testKeyParameterValidation();

        try
        {
            new RSAEngine().processBlock(new byte[]{ 1 }, 0, 1);
            fail("failed initialisation check");
        }
        catch (IllegalStateException e)
        {
            // expected
        }
    }


    public static void main(
        String[]    args)
    {
        runTest(new RSATest());
    }
}
