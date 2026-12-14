package org.bouncycastle.jcajce.provider.keystore;

import org.bouncycastle.jcajce.provider.config.ConfigurableProvider;
import org.bouncycastle.jcajce.provider.util.AsymmetricAlgorithmProvider;

public class BC
{
    /**
     * Opt in to handling legacy version 0/1 BKS keystores. Those stores derive the HMAC integrity
     * key at only the digest size in bits (a 16-bit key for SHA-1), which is brute-forceable
     * offline, so by default the default BKS keystore type refuses to load them. Set this property
     * to "true" to read or create the weak legacy format (e.g. to migrate an old store); it also
     * gates registration of the separate BKS-V1 keystore type.
     */
    private static final String BKS_ENABLE_V1 = "org.bouncycastle.bks.enable_v1";

    private static final String PREFIX = "org.bouncycastle.jcajce.provider.keystore" + ".bc.";

    public static class Mappings
        extends AsymmetricAlgorithmProvider
    {
        public Mappings()
        {
        }

        public void configure(ConfigurableProvider provider)
        {
            provider.addAlgorithm("KeyStore.BKS", PREFIX + "BcKeyStoreSpi$Std");

            if (isBksV1Enabled())
            {
                provider.addAlgorithm("KeyStore.BKS-V1", PREFIX + "BcKeyStoreSpi$Version1");
            }

            provider.addAlgorithm("KeyStore.BouncyCastle", PREFIX + "BcKeyStoreSpi$BouncyCastleStore");
            provider.addAlgorithm("Alg.Alias.KeyStore.UBER", "BouncyCastle");
            provider.addAlgorithm("Alg.Alias.KeyStore.BOUNCYCASTLE", "BouncyCastle");
            provider.addAlgorithm("Alg.Alias.KeyStore.bouncycastle", "BouncyCastle");
        }

        private static boolean isBksV1Enabled()
        {
            try
            {
                return "true".equalsIgnoreCase(System.getProperty(BKS_ENABLE_V1));
            }
            catch (SecurityException e)
            {
                return false;
            }
        }
    }
}
