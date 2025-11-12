using System;
using System.Security.Cryptography;
using System.Text;
using System.Linq;

namespace LicenseManager
{
    /// <summary>
    /// Generates and validates license keys using modern cryptographic standards
    /// </summary>
    public class KeyGenerator
    {
        private const string ValidChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        private const int KeyLength = 25;
        private const int GroupSize = 5;
        private const int GroupCount = 5;
        private readonly ECDsa _ecdsaKey;

        /// <summary>
        /// Initializes a new instance of the KeyGenerator class
        /// </summary>
        public KeyGenerator()
        {
            _ecdsaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        }

        /// <summary>
        /// Generates a new activation key with embedded product information and signature
        /// </summary>
        /// <param name="productId">The product identifier</param>
        /// <param name="hardwareFingerprint">The hardware fingerprint</param>
        /// <returns>A formatted activation key</returns>
        public string GenerateKey(string productId, string hardwareFingerprint)
        {
            if (string.IsNullOrEmpty(productId))
                throw new ArgumentException("Product ID cannot be empty", nameof(productId));
            if (string.IsNullOrEmpty(hardwareFingerprint))
                throw new ArgumentException("Hardware fingerprint cannot be empty", nameof(hardwareFingerprint));

            // Generate base key data
            var keyData = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(keyData);
            }

            // Combine product info and hardware fingerprint
            var dataToSign = Encoding.UTF8.GetBytes($"{productId}:{hardwareFingerprint}:{Convert.ToBase64String(keyData)}");
            
            // Sign the data using ECDSA
            var signature = _ecdsaKey.SignData(dataToSign, HashAlgorithmName.SHA256);
            
            // Combine all components into final key
            var combinedData = new byte[keyData.Length + signature.Length];
            Buffer.BlockCopy(keyData, 0, combinedData, 0, keyData.Length);
            Buffer.BlockCopy(signature, 0, combinedData, keyData.Length, signature.Length);

            // Convert to base32-like format using ValidChars
            var key = new StringBuilder();
            var base32Chars = ConvertToBase32Format(combinedData);

            // Format into groups
            for (int i = 0; i < base32Chars.Length; i++)
            {
                if (i > 0 && i % GroupSize == 0)
                    key.Append('-');
                key.Append(base32Chars[i]);
            }

            return key.ToString();
        }

        /// <summary>
        /// Validates a license key against product information and hardware fingerprint
        /// </summary>
        /// <param name="key">The key to validate</param>
        /// <param name="productId">The product identifier</param>
        /// <param name="hardwareFingerprint">The hardware fingerprint</param>
        /// <returns>True if the key is valid, false otherwise</returns>
        public bool ValidateKey(string key, string productId, string hardwareFingerprint)
        {
            try
            {
                if (!ValidateKeyFormat(key))
                    return false;

                // Remove formatting
                key = key.Replace("-", "");
                
                // Convert from base32-like format
                var combinedData = ConvertFromBase32Format(key);
                
                // Extract components
                var keyData = new byte[16];
                var signature = new byte[combinedData.Length - 16];
                Buffer.BlockCopy(combinedData, 0, keyData, 0, 16);
                Buffer.BlockCopy(combinedData, 16, signature, 0, signature.Length);

                // Reconstruct original data
                var dataToVerify = Encoding.UTF8.GetBytes($"{productId}:{hardwareFingerprint}:{Convert.ToBase64String(keyData)}");
                
                // Verify signature
                return _ecdsaKey.VerifyData(dataToVerify, signature, HashAlgorithmName.SHA256);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Validates the format of an activation key
        /// </summary>
        /// <param name="key">The key to validate</param>
        /// <returns>True if the key format is valid, false otherwise</returns>
        public bool ValidateKeyFormat(string key)
        {
            if (string.IsNullOrWhiteSpace(key))
                return false;

            // Remove dashes for validation
            key = key.Replace("-", "");

            if (key.Length != KeyLength - (GroupCount - 1))
                return false;

            // Verify all characters are valid
            return key.All(c => ValidChars.Contains(c));
        }

        private string ConvertToBase32Format(byte[] data)
        {
            var result = new StringBuilder();
            int bitsRemaining = 0;
            int buffer = 0;

            foreach (byte b in data)
            {
                buffer = (buffer << 8) | b;
                bitsRemaining += 8;

                while (bitsRemaining >= 5)
                {
                    int index = (buffer >> (bitsRemaining - 5)) & 31;
                    result.Append(ValidChars[index]);
                    bitsRemaining -= 5;
                }
            }

            if (bitsRemaining > 0)
            {
                int index = (buffer << (5 - bitsRemaining)) & 31;
                result.Append(ValidChars[index]);
            }

            return result.ToString();
        }

        private byte[] ConvertFromBase32Format(string input)
        {
            var result = new byte[input.Length * 5 / 8];
            int buffer = 0;
            int bitsRemaining = 0;
            int resultIndex = 0;

            foreach (char c in input)
            {
                int value = ValidChars.IndexOf(c);
                if (value < 0)
                    throw new ArgumentException("Invalid character in key");

                buffer = (buffer << 5) | value;
                bitsRemaining += 5;

                if (bitsRemaining >= 8)
                {
                    result[resultIndex++] = (byte)(buffer >> (bitsRemaining - 8));
                    bitsRemaining -= 8;
                }
            }

            return result;
        }

        /// <summary>
        /// Gets the public key for external validation
        /// </summary>
        /// <returns>The public key in PEM format</returns>
        public string GetPublicKey()
        {
            return Convert.ToBase64String(_ecdsaKey.ExportSubjectPublicKeyInfo());
        }

        /// <summary>
        /// Imports a public key for validation
        /// </summary>
        /// <param name="publicKeyPem">The public key in PEM format</param>
        public void ImportPublicKey(string publicKeyPem)
        {
            var publicKeyBytes = Convert.FromBase64String(publicKeyPem);
            _ecdsaKey.ImportSubjectPublicKeyInfo(publicKeyBytes, out _);
        }
    }
}
    
