package org.bouncycastle.crypto.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.BasicAgreement;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.KeyEncoder;
import org.bouncycastle.crypto.agreement.DHAgreement;
import org.bouncycastle.crypto.agreement.DHBasicAgreement;
import org.bouncycastle.crypto.agreement.DHStandardGroups;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.engines.IESEngine;
import org.bouncycastle.crypto.generators.DHBasicKeyPairGenerator;
import org.bouncycastle.crypto.generators.DHKeyPairGenerator;
import org.bouncycastle.crypto.generators.DHParametersGenerator;
import org.bouncycastle.crypto.generators.EphemeralKeyPairGenerator;
import org.bouncycastle.crypto.generators.KDF2BytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.DHKeyGenerationParameters;
import org.bouncycastle.crypto.params.DHParameters;
import org.bouncycastle.crypto.params.DHPrivateKeyParameters;
import org.bouncycastle.crypto.params.DHPublicKeyParameters;
import org.bouncycastle.crypto.params.IESParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.parsers.DHIESPublicKeyParser;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.bouncycastle.util.test.SimpleTest;

public class DHTest
    extends SimpleTest
{
    private BigInteger g512 = new BigInteger("153d5d6172adb43045b68ae8e1de1070b6137005686d29d3d73a7749199681ee5b212c9b96bfdcfa5b20cd5e3fd2044895d609cf9b410b7a0f12ca1cb9a428cc", 16);
    private BigInteger p512 = new BigInteger("9494fec095f3b85ee286542b3836fc81a5dd0a0349b4c239dd38744d488cf8e31db8bcb7d33b41abb9e5a33cca9144b1cef332c94bf0573bf047a3aca98cdf3b", 16);

    private BigInteger g768 = new BigInteger("7c240073c1316c621df461b71ebb0cdcc90a6e5527e5e126633d131f87461c4dc4afc60c2cb0f053b6758871489a69613e2a8b4c8acde23954c08c81cbd36132cfd64d69e4ed9f8e51ed6e516297206672d5c0a69135df0a5dcf010d289a9ca1", 16);
    private BigInteger p768 = new BigInteger("8c9dd223debed1b80103b8b309715be009d48860ed5ae9b9d5d8159508efd802e3ad4501a7f7e1cfec78844489148cd72da24b21eddd01aa624291c48393e277cfc529e37075eccef957f3616f962d15b44aeab4039d01b817fde9eaa12fd73f", 16);

    private BigInteger  g1024 = new BigInteger("1db17639cdf96bc4eabba19454f0b7e5bd4e14862889a725c96eb61048dcd676ceb303d586e30f060dbafd8a571a39c4d823982117da5cc4e0f89c77388b7a08896362429b94a18a327604eb7ff227bffbc83459ade299e57b5f77b50fb045250934938efa145511166e3197373e1b5b1e52de713eb49792bedde722c6717abf", 16);
    private BigInteger  p1024 = new BigInteger("a00e283b3c624e5b2b4d9fbc2653b5185d99499b00fd1bf244c6f0bb817b4d1c451b2958d62a0f8a38caef059fb5ecd25d75ed9af403f5b5bdab97a642902f824e3c13789fed95fa106ddfe0ff4a707c85e2eb77d49e68f2808bcea18ce128b178cd287c6bc00efa9a1ad2a673fe0dceace53166f75b81d6709d5f8af7c66bb7", 16);

    public String getName()
    {
        return "DH";
    }

    private void testDH(
        int         size,
        BigInteger  g,
        BigInteger  p)
    {
        DHKeyPairGenerator kpGen = getDHKeyPairGenerator(g, p);

        //
        // generate first pair
        //
        AsymmetricCipherKeyPair     pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu1 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv1 = (DHPrivateKeyParameters)pair.getPrivate();
        //
        // generate second pair
        //
        pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu2 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv2 = (DHPrivateKeyParameters)pair.getPrivate();

        //
        // two way
        //
        DHAgreement    e1 = new DHAgreement();
        DHAgreement    e2 = new DHAgreement();

        e1.init(pv1);
        e2.init(pv2);

        BigInteger  m1 = e1.calculateMessage();
        BigInteger  m2 = e2.calculateMessage();

        BigInteger   k1 = e1.calculateAgreement(pu2, m2);
        BigInteger   k2 = e2.calculateAgreement(pu1, m1);

        if (!k1.equals(k2))
        {
            fail(size + " bit 2-way test failed");
        }
    }

    private void testDHBasic(
        int         size,
        int         privateValueSize,
        BigInteger  g,
        BigInteger  p)
    {
        DHBasicKeyPairGenerator kpGen = getDHBasicKeyPairGenerator(g, p, privateValueSize);

        //
        // generate first pair
        //
        AsymmetricCipherKeyPair     pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu1 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv1 = (DHPrivateKeyParameters)pair.getPrivate();

        checkKeySize(privateValueSize, pv1);
        //
        // generate second pair
        //
        pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu2 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv2 = (DHPrivateKeyParameters)pair.getPrivate();

        checkKeySize(privateValueSize, pv2);
        //
        // two way
        //
        DHBasicAgreement    e1 = new DHBasicAgreement();
        DHBasicAgreement    e2 = new DHBasicAgreement();

        e1.init(pv1);
        e2.init(pv2);

        BigInteger   k1 = e1.calculateAgreement(pu2);
        BigInteger   k2 = e2.calculateAgreement(pu1);

        if (!k1.equals(k2))
        {
            fail("basic " + size + " bit 2-way test failed");
        }
    }

    private void checkKeySize(
        int privateValueSize,
        DHPrivateKeyParameters priv)
    {
        if (privateValueSize != 0)
        {
            if (priv.getX().bitLength() != privateValueSize)
            {
                fail("limited key check failed for key size " + privateValueSize);
            }
        }
    }

    private void testGPWithRandom(
        DHKeyPairGenerator kpGen)
    {
        //
        // generate first pair
        //
        AsymmetricCipherKeyPair     pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu1 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv1 = (DHPrivateKeyParameters)pair.getPrivate();
        //
        // generate second pair
        //
        pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu2 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv2 = (DHPrivateKeyParameters)pair.getPrivate();

        //
        // two way
        //
        DHAgreement    e1 = new DHAgreement();
        DHAgreement    e2 = new DHAgreement();

        e1.init(new ParametersWithRandom(pv1, new SecureRandom()));
        e2.init(new ParametersWithRandom(pv2, new SecureRandom()));

        BigInteger   m1 = e1.calculateMessage();
        BigInteger   m2 = e2.calculateMessage();

        BigInteger   k1 = e1.calculateAgreement(pu2, m2);
        BigInteger   k2 = e2.calculateAgreement(pu1, m1);
        
        if (!k1.equals(k2))
        {
            fail("basic with random 2-way test failed");
        }
    }
    
    private void testSimpleWithRandom(
        DHBasicKeyPairGenerator kpGen)
    {
        //
        // generate first pair
        //
        AsymmetricCipherKeyPair     pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu1 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv1 = (DHPrivateKeyParameters)pair.getPrivate();
        //
        // generate second pair
        //
        pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu2 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv2 = (DHPrivateKeyParameters)pair.getPrivate();

        //
        // two way
        //
        DHBasicAgreement    e1 = new DHBasicAgreement();
        DHBasicAgreement    e2 = new DHBasicAgreement();

        e1.init(new ParametersWithRandom(pv1, new SecureRandom()));
        e2.init(new ParametersWithRandom(pv2, new SecureRandom()));

        BigInteger   k1 = e1.calculateAgreement(pu2);
        BigInteger   k2 = e2.calculateAgreement(pu1);

        if (!k1.equals(k2))
        {
            fail("basic with random 2-way test failed");
        }
    }

    private DHBasicKeyPairGenerator getDHBasicKeyPairGenerator(
        BigInteger g,
        BigInteger p,
        int        privateValueSize)
    {
        DHParameters                dhParams = new DHParameters(p, g, null, privateValueSize);
        DHKeyGenerationParameters   params = new DHKeyGenerationParameters(new SecureRandom(), dhParams);
        DHBasicKeyPairGenerator     kpGen = new DHBasicKeyPairGenerator();

        kpGen.init(params);
        
        return kpGen;
    }
    
    private DHKeyPairGenerator getDHKeyPairGenerator(
        BigInteger g,
        BigInteger p)
    {
        DHParameters                dhParams = new DHParameters(p, g);
        DHKeyGenerationParameters   params = new DHKeyGenerationParameters(new SecureRandom(), dhParams);
        DHKeyPairGenerator          kpGen = new DHKeyPairGenerator();

        kpGen.init(params);
        
        return kpGen;
    }
    
    /**
     * this test is can take quiet a while
     */
    private void testGeneration(
        int         size)
    {
        DHParametersGenerator       pGen = new DHParametersGenerator();

        pGen.init(size, 10, new SecureRandom());

        DHParameters                dhParams = pGen.generateParameters();

        if (dhParams.getL() != 0)
        {
            fail("DHParametersGenerator failed to set J to 0 in generated DHParameters");
        }

        DHKeyGenerationParameters   params = new DHKeyGenerationParameters(new SecureRandom(), dhParams);

        DHBasicKeyPairGenerator     kpGen = new DHBasicKeyPairGenerator();

        kpGen.init(params);

        //
        // generate first pair
        //
        AsymmetricCipherKeyPair     pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu1 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv1 = (DHPrivateKeyParameters)pair.getPrivate();
        
        //
        // generate second pair
        //
        params = new DHKeyGenerationParameters(new SecureRandom(), pu1.getParameters());

        kpGen.init(params);

        pair = kpGen.generateKeyPair();

        DHPublicKeyParameters       pu2 = (DHPublicKeyParameters)pair.getPublic();
        DHPrivateKeyParameters      pv2 = (DHPrivateKeyParameters)pair.getPrivate();

        //
        // two way
        //
        DHBasicAgreement    e1 = new DHBasicAgreement();
        DHBasicAgreement    e2 = new DHBasicAgreement();

        e1.init(new ParametersWithRandom(pv1, new SecureRandom()));
        e2.init(new ParametersWithRandom(pv2, new SecureRandom()));

        BigInteger   k1 = e1.calculateAgreement(pu2);
        BigInteger   k2 = e2.calculateAgreement(pu1);

        if (!k1.equals(k2))
        {
            fail("basic with " + size + " bit 2-way test failed");
        }
    }
    private void testBounds()
    {
         BigInteger p1 = new BigInteger("00C8028E9151C6B51BCDB35C1F6B2527986A72D8546AE7A4BF41DC4289FF9837EE01592D36C324A0F066149B8B940C86C87D194206A39038AE3396F8E12435BB74449B70222D117B8A2BB77CB0D67A5D664DDE7B75E0FEC13CE0CAF258DAF3ADA0773F6FF0F2051D1859929AAA53B07809E496B582A89C3D7DA8B6E38305626621", 16);
         BigInteger g1 = new BigInteger("1F869713181464577FE4026B47102FA0D7675503A4FCDA810881FAEC3524E6DBAEA9B96561EF7F8BEA76466DF11C2F3EB1A90CC5851735BF860606481257EECE6418C0204E61004E85D7131CE54BCBC7AD67E53C79DCB715E7C8D083DCD85D728283EC8F96839B4C9FA7C0727C472BEB94E4613CAFA8D580119C0AF4BF8AF252", 16);
         int l1 = 1023;

         BigInteger p2 = new BigInteger("00B333C98720220CC3946F494E25231B3E19F9AD5F6B19F4E7ABF80D8826C491C3224D4F7415A14A7C11D1BE584405FED12C3554F103E56A72D986CA5E325BB9DE07AC37D1EAE5E5AC724D32EF638F0E4462D4C1FC7A45B9FD3A5DF5EC36A1FA4DAA3FBB66AA42B1B71DF416AB547E987513426C7BB8634F5F4D37705514FDC1E1", 16);
         BigInteger g2 = new BigInteger("2592F5A99FE46313650CCE66C94C15DBED9F4A45BD05C329986CF5D3E12139F0405A47C6385FEA27BFFEDC4CBABC5BB151F3BEE7CC3D51567F1E2B12A975AA9F48A70BDAAE7F5B87E70ADCF902490A3CBEFEDA41EBA8E12E02B56120B5FDEFBED07F5EAD3AE020DF3C8233216F8F0D35E13A7AE4DA5CBCC0D91EADBF20C281C6", 16);
         int l2 = 1024;

        DHKeyGenerationParameters   params1 = new DHKeyGenerationParameters(new SecureRandom(), new DHParameters(p1, g1, null, l1));
        DHKeyGenerationParameters   params2 = new DHKeyGenerationParameters(new SecureRandom(), new DHParameters(p2, g2, null, l2));

        DHBasicKeyPairGenerator     kpGen = new DHBasicKeyPairGenerator();

        kpGen.init(params1);
        kpGen.init(params2);
    }

    private void testMaliciousMessage()
    {
        // Both peer-supplied values to calculateAgreement are raised to our (potentially static)
        // private key, so a peer sending a small-order or out-of-range element could mount a
        // small-subgroup confinement attack and recover our private key. Both must be validated as
        // DH public values, even when the other value is well-formed and uses our own parameters.
        DHKeyPairGenerator kpGen = getDHKeyPairGenerator(g512, p512);
        DHParameters dhParams = ((DHPublicKeyParameters)kpGen.generateKeyPair().getPublic()).getParameters();

        DHAgreement dh = new DHAgreement();
        dh.init(kpGen.generateKeyPair().getPrivate());
        dh.calculateMessage();

        DHPublicKeyParameters goodPub = (DHPublicKeyParameters)kpGen.generateKeyPair().getPublic();
        BigInteger goodMessage = ((DHPublicKeyParameters)kpGen.generateKeyPair().getPublic()).getY();

        BigInteger one = BigInteger.valueOf(1);
        BigInteger two = BigInteger.valueOf(2);

        // p-1 has order 2; it is also out of the accepted [2, p-2] range.
        BigInteger orderTwo = dhParams.getP().subtract(one);

        // A malicious 'message' must be rejected even when 'pub' is well-formed.
        BigInteger[] badValues = new BigInteger[]{ one, orderTwo, dhParams.getP() };
        for (int i = 0; i < badValues.length; ++i)
        {
            try
            {
                dh.calculateAgreement(goodPub, badValues[i]);
                fail("DHAgreement accepted malicious message " + badValues[i]);
            }
            catch (IllegalArgumentException e)
            {
                // expected
            }
        }

        // A malicious 'pub' must be rejected even when 'message' is well-formed. DHWeakPubKey is
        // constructed with a dummy Y, then returns a weak value from the overridden getY() - so
        // calculateAgreement must validate the value it actually uses rather than trust the type.
        for (int i = 0; i < badValues.length; ++i)
        {
            try
            {
                dh.calculateAgreement(new DHWeakPubKey(badValues[i], dhParams), goodMessage);
                fail("DHAgreement accepted malicious public key " + badValues[i]);
            }
            catch (IllegalArgumentException e)
            {
                // expected
            }
        }

        // A plain DHPublicKeyParameters carrying a weak Y must be rejected as well.
        for (int i = 0; i < badValues.length; ++i)
        {
            try
            {
                dh.calculateAgreement(new DHPublicKeyParameters(badValues[i], dhParams), goodMessage);
                fail("DHAgreement accepted malicious public key parameters " + badValues[i]);
            }
            catch (IllegalArgumentException e)
            {
                // expected
            }
        }

        // With a known subgroup order q, an in-range element outside the order-q subgroup must also
        // be rejected. For the safe prime of RFC 3526 group 14 (p = 7 mod 8), p-2 is a quadratic
        // non-residue, so it lies outside the order-q subgroup, q = (p-1)/2.
        DHParameters group14 = DHStandardGroups.rfc3526_2048;
        BigInteger q = group14.getP().subtract(one).shiftRight(1);
        DHParameters groupParams = new DHParameters(group14.getP(), group14.getG(), q);
        DHKeyPairGenerator groupKpGen = new DHKeyPairGenerator();
        groupKpGen.init(new DHKeyGenerationParameters(new SecureRandom(), groupParams));

        DHAgreement groupDh = new DHAgreement();
        groupDh.init(groupKpGen.generateKeyPair().getPrivate());
        groupDh.calculateMessage();

        DHPublicKeyParameters groupGoodPub = (DHPublicKeyParameters)groupKpGen.generateKeyPair().getPublic();
        BigInteger groupGoodMessage = ((DHPublicKeyParameters)groupKpGen.generateKeyPair().getPublic()).getY();

        BigInteger nonSubgroup = groupParams.getP().subtract(two);

        try
        {
            groupDh.calculateAgreement(groupGoodPub, nonSubgroup);
            fail("DHAgreement accepted out-of-subgroup message");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }

        try
        {
            groupDh.calculateAgreement(new DHWeakPubKey(nonSubgroup, groupParams), groupGoodMessage);
            fail("DHAgreement accepted out-of-subgroup public key");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }

        try
        {
            groupDh.calculateAgreement(new DHPublicKeyParameters(nonSubgroup, groupParams), groupGoodMessage);
            fail("DHAgreement accepted out-of-subgroup public key parameters");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }

        // Well-formed values in the correct subgroup must still agree.
        DHAgreement groupPeer = new DHAgreement();
        AsymmetricCipherKeyPair groupPair1 = groupKpGen.generateKeyPair();
        AsymmetricCipherKeyPair groupPair2 = groupKpGen.generateKeyPair();

        groupDh.init(groupPair1.getPrivate());
        groupPeer.init(groupPair2.getPrivate());

        BigInteger m1 = groupDh.calculateMessage();
        BigInteger m2 = groupPeer.calculateMessage();

        BigInteger k1 = groupDh.calculateAgreement((DHPublicKeyParameters)groupPair2.getPublic(), m2);
        BigInteger k2 = groupPeer.calculateAgreement((DHPublicKeyParameters)groupPair1.getPublic(), m1);

        if (!k1.equals(k2))
        {
            fail("DHAgreement with subgroup parameters 2-way test failed");
        }
    }

    private void testPublicKeyValidation()
    {
        BigInteger one = BigInteger.valueOf(1);
        BigInteger two = BigInteger.valueOf(2);

        DHParameters dhParams = new DHParameters(p512, g512);

        try
        {
            new DHPublicKeyParameters(null, dhParams);
            fail("DHPublicKeyParameters accepted a null Y");
        }
        catch (NullPointerException e)
        {
            checkMessage("y value cannot be null", e);
        }

        // without Q only the TLS range check [2, p - 2] can be applied; p - 1 has order 2.
        BigInteger[] outOfRange = new BigInteger[]{ BigInteger.valueOf(-1), BigInteger.valueOf(0), one,
            p512.subtract(one), p512, p512.add(one) };
        for (int i = 0; i != outOfRange.length; i++)
        {
            try
            {
                new DHPublicKeyParameters(outOfRange[i], dhParams);
                fail("DHPublicKeyParameters accepted out of range Y " + outOfRange[i]);
            }
            catch (IllegalArgumentException e)
            {
                checkMessage("invalid DH public key", e);
            }
        }

        new DHPublicKeyParameters(two, dhParams);
        new DHPublicKeyParameters(p512.subtract(two), dhParams);

        // with Q the value must also lie in the order-q subgroup. For the safe prime of RFC 3526
        // group 14 (p = 7 mod 8), p - 2 is a quadratic non-residue, so it is outside that subgroup.
        DHParameters group14 = DHStandardGroups.rfc3526_2048;
        BigInteger q = group14.getP().subtract(one).shiftRight(1);
        DHParameters groupParams = new DHParameters(group14.getP(), group14.getG(), q);

        try
        {
            new DHPublicKeyParameters(groupParams.getP().subtract(two), groupParams);
            fail("DHPublicKeyParameters accepted Y outside of the subgroup");
        }
        catch (IllegalArgumentException e)
        {
            checkMessage("Y value does not appear to be in correct group", e);
        }

        // 1 and p + 1 (= 1 mod p) satisfy y^q = 1 mod p but are trivial, so must still be refused.
        BigInteger[] trivial = new BigInteger[]{ one, groupParams.getP().subtract(one), groupParams.getP().add(one) };
        for (int i = 0; i != trivial.length; i++)
        {
            try
            {
                new DHPublicKeyParameters(trivial[i], groupParams);
                fail("DHPublicKeyParameters accepted trivial Y " + trivial[i]);
            }
            catch (IllegalArgumentException e)
            {
                checkMessage("invalid DH public key", e);
            }
        }

        DHKeyPairGenerator groupKpGen = new DHKeyPairGenerator();
        groupKpGen.init(new DHKeyGenerationParameters(new SecureRandom(), groupParams));

        DHPublicKeyParameters goodPub = (DHPublicKeyParameters)groupKpGen.generateKeyPair().getPublic();

        new DHPublicKeyParameters(goodPub.getY(), groupParams);
    }

    private void testBasicAgreementSharedKeyOne()
    {
        BigInteger one = BigInteger.valueOf(1);

        // a public value that reduces the shared key to 1 must be refused, even if it got past
        // the DHPublicKeyParameters checks (DHWeakPubKey overrides getY()).
        DHKeyPairGenerator kpGen = getDHKeyPairGenerator(g512, p512);
        AsymmetricCipherKeyPair pair = kpGen.generateKeyPair();
        DHParameters dhParams = ((DHPublicKeyParameters)pair.getPublic()).getParameters();

        DHBasicAgreement agree = new DHBasicAgreement();
        agree.init(pair.getPrivate());

        try
        {
            agree.calculateAgreement(new DHWeakPubKey(one, dhParams));
            fail("DHBasicAgreement accepted a shared key of 1");
        }
        catch (IllegalStateException e)
        {
            checkMessage("Shared key can't be 1", e);
        }

        // an in-range, in-subgroup Y combined with a private value that is a multiple of the
        // subgroup order also gives a shared key of 1. For RFC 3526 group 14, g = 2 has order q.
        DHParameters group14 = DHStandardGroups.rfc3526_2048;
        BigInteger q = group14.getP().subtract(one).shiftRight(1);
        DHParameters groupParams = new DHParameters(group14.getP(), group14.getG(), q);

        agree.init(new DHPrivateKeyParameters(q, groupParams));

        try
        {
            agree.calculateAgreement(new DHPublicKeyParameters(groupParams.getG(), groupParams));
            fail("DHBasicAgreement accepted a shared key of 1 for an in-subgroup Y");
        }
        catch (IllegalStateException e)
        {
            checkMessage("Shared key can't be 1", e);
        }
    }

    private void testDHIESInvalidEphemeralKey()
        throws Exception
    {
        // A DHIES sender controls the ephemeral public key the recipient raises its static private key
        // to. Sending p - 1 (order 2) makes the recipient's shared value 1 or p - 1 depending on the
        // parity of its private key, so an attacker who encrypts once under each guess learns that bit
        // from whichever ciphertext decrypts. The recipient must refuse the key instead.
        DHKeyPairGenerator kpGen = getDHKeyPairGenerator(g512, p512);
        AsymmetricCipherKeyPair recipient = kpGen.generateKeyPair();
        DHParameters dhParams = ((DHPublicKeyParameters)recipient.getPublic()).getParameters();

        final int fieldSize = (dhParams.getP().bitLength() + 7) / 8;
        final BigInteger orderTwo = dhParams.getP().subtract(BigInteger.valueOf(1));

        IESParameters iesParams = new IESParameters(Hex.decode("0102030405060708"), Hex.decode("0807060504030201"), 64);
        byte[] message = Hex.decode("1234567890abcdef");

        BigInteger[] guesses = new BigInteger[]{ BigInteger.valueOf(1), orderTwo };
        for (int i = 0; i != guesses.length; i++)
        {
            IESEngine attacker = new IESEngine(new FixedAgreement(guesses[i], fieldSize),
                new KDF2BytesGenerator(new SHA1Digest()), new HMac(new SHA1Digest()));

            attacker.init((AsymmetricKeyParameter)recipient.getPublic(), iesParams,
                new EphemeralKeyPairGenerator(kpGen, new KeyEncoder()
                {
                    public byte[] getEncoded(AsymmetricKeyParameter keyParameter)
                    {
                        return BigIntegers.asUnsignedByteArray(fieldSize, orderTwo);
                    }
                }));

            byte[] cipherText = attacker.processBlock(message, 0, message.length);

            IESEngine victim = new IESEngine(new DHBasicAgreement(),
                new KDF2BytesGenerator(new SHA1Digest()), new HMac(new SHA1Digest()));

            victim.init((AsymmetricKeyParameter)recipient.getPrivate(), iesParams, new DHIESPublicKeyParser(dhParams));

            try
            {
                victim.processBlock(cipherText, 0, cipherText.length);
                fail("DHIES accepted an ephemeral public key of order 2");
            }
            catch (InvalidCipherTextException e)
            {
                // expected
            }
        }
    }

    private void checkMessage(String expected, Exception e)
    {
        if (!expected.equals(e.getMessage()))
        {
            fail("wrong exception message: expected \"" + expected + "\" got \"" + e.getMessage() + "\"");
        }
    }

    public void performTest()
        throws Exception
    {
        testDHBasic(512, 0, g512, p512);
        testDHBasic(768, 0, g768, p768);
        testDHBasic(1024, 0, g1024, p1024);

        testDHBasic(512, 64, g512, p512);
        testDHBasic(768, 128, g768, p768);
        testDHBasic(1024, 256, g1024, p1024);

        testDH(512, g512, p512);
        testDH(768, g768, p768);
        testDH(1024, g1024, p1024);

        testBounds();

        testMaliciousMessage();

        testPublicKeyValidation();

        testBasicAgreementSharedKeyOne();

        testDHIESInvalidEphemeralKey();

        //
        // generation test.
        //
        testGeneration(256);
        
        //
        // with random test
        //
        DHBasicKeyPairGenerator     kpBasicGen = getDHBasicKeyPairGenerator(g512, p512, 0);
        
        testSimpleWithRandom(kpBasicGen);
        
        DHKeyPairGenerator          kpGen = getDHKeyPairGenerator(g512, p512);
        
        testGPWithRandom(kpGen);
        
        //
        // parameter tests
        //
        DHAgreement             dh = new DHAgreement();
        AsymmetricCipherKeyPair dhPair = kpGen.generateKeyPair();
        
        try
        {
            dh.init(dhPair.getPublic());
            fail("DHAgreement key check failed");
        }
        catch (IllegalArgumentException e)
        {
            // ignore
        }
        
        DHKeyPairGenerator      kpGen768 = getDHKeyPairGenerator(g768, p768);
        
        try
        {
            dh.init(dhPair.getPrivate());
            
            dh.calculateAgreement((DHPublicKeyParameters)kpGen768.generateKeyPair().getPublic(), BigInteger.valueOf(100));
            
            fail("DHAgreement agreement check failed");
        }
        catch (IllegalArgumentException e)
        {
            // ignore
        }
        
        DHBasicAgreement        dhBasic = new DHBasicAgreement();
        AsymmetricCipherKeyPair dhBasicPair = kpBasicGen.generateKeyPair();
 
        try
        {
            dhBasic.init(dhBasicPair.getPublic());
            fail("DHBasicAgreement key check failed");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
        
        DHBasicKeyPairGenerator      kpBasicGen768 = getDHBasicKeyPairGenerator(g768, p768, 0);
        
        try
        {
            dhBasic.init(dhPair.getPrivate());
            
            dhBasic.calculateAgreement((DHPublicKeyParameters)kpBasicGen768.generateKeyPair().getPublic());
            
            fail("DHBasicAgreement agreement check failed");
        }
        catch (IllegalArgumentException e)
        {
            // expected
        }
    }

    public static void main(
        String[]    args)
    {
        runTest(new DHTest());
    }

    private static class DHWeakPubKey
        extends DHPublicKeyParameters
    {
        private final BigInteger weakY;

        DHWeakPubKey(BigInteger weakY, DHParameters parameters)
        {
            super(BigInteger.valueOf(2), parameters);

            this.weakY = weakY;
        }

        public BigInteger getY()
        {
            return weakY;
        }
    }

    private static class FixedAgreement
        implements BasicAgreement
    {
        private final BigInteger z;
        private final int fieldSize;

        FixedAgreement(BigInteger z, int fieldSize)
        {
            this.z = z;
            this.fieldSize = fieldSize;
        }

        public void init(CipherParameters param)
        {
        }

        public int getFieldSize()
        {
            return fieldSize;
        }

        public BigInteger calculateAgreement(CipherParameters pubKey)
        {
            return z;
        }
    }
}
