using System;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Text;

namespace LicenseManager
{
    /// <summary>
    /// Represents a token used for software activation with enhanced security
    /// </summary>
    public class ActivationToken
    {
        /// <summary>
        /// Email address of the user activating the software
        /// </summary>
        [Required(ErrorMessage = "Email is required")]
        [EmailAddress(ErrorMessage = "Invalid email address")]
        public string Email { get; set; } = string.Empty;

        /// <summary>
        /// Unique identifier for the product being activated
        /// </summary>
        [Required(ErrorMessage = "Product ID is required")]
        [RegularExpression(@"^[A-Z0-9]{8}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{12}$", 
            ErrorMessage = "Invalid Product ID format")]
        public string ProductId { get; set; } = string.Empty;

        /// <summary>
        /// Hardware fingerprint of the system requesting activation
        /// </summary>
        [Required(ErrorMessage = "Hardware fingerprint is required")]
        [MinLength(32, ErrorMessage = "Hardware fingerprint must be at least 32 characters")]
        public string HardwareFingerprint { get; set; } = string.Empty;

        /// <summary>
        /// When the activation request was created
        /// </summary>
        [Required(ErrorMessage = "Timestamp is required")]
        public DateTime Timestamp { get; set; }

        /// <summary>
        /// Unique nonce for preventing replay attacks
        /// </summary>
        [Required(ErrorMessage = "Nonce is required")]
        public string Nonce { get; set; } = string.Empty;

        /// <summary>
        /// Digital signature of the token data
        /// </summary>
        public string Signature { get; set; } = string.Empty;

        /// <summary>
        /// Version of the client software requesting activation
        /// </summary>
        [Required(ErrorMessage = "Client version is required")]
        public string ClientVersion { get; set; } = string.Empty;

        /// <summary>
        /// Additional metadata about the activation request
        /// </summary>
        public ActivationMetadata Metadata { get; set; } = new ActivationMetadata();

        /// <summary>
        /// Validates the activation token
        /// </summary>
        /// <returns>True if valid, false otherwise</returns>
        public bool Validate()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(Email) || !new EmailAddressAttribute().IsValid(Email))
                    return false;

                if (string.IsNullOrWhiteSpace(ProductId) || !System.Text.RegularExpressions.Regex.IsMatch(ProductId, 
                    @"^[A-Z0-9]{8}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{12}$"))
                    return false;

                if (string.IsNullOrWhiteSpace(HardwareFingerprint) || HardwareFingerprint.Length < 32)
                    return false;

                if (string.IsNullOrWhiteSpace(Nonce) || Nonce.Length < 16)
                    return false;

                if (string.IsNullOrWhiteSpace(ClientVersion))
                    return false;

                if (Timestamp == default)
                    return false;

                // Token should not be from the future
                if (Timestamp > DateTime.UtcNow)
                    return false;

                // Token should not be too old (24 hours)
                if (Timestamp.AddHours(24) < DateTime.UtcNow)
                    return false;

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Signs the token data using the provided private key
        /// </summary>
        /// <param name="privateKey">The private key to sign with</param>
        public void Sign(ECDsa privateKey)
        {
            var dataToSign = GetDataToSign();
            var signature = privateKey.SignData(dataToSign, HashAlgorithmName.SHA256);
            Signature = Convert.ToBase64String(signature);
        }

        /// <summary>
        /// Verifies the token signature using the provided public key
        /// </summary>
        /// <param name="publicKey">The public key to verify with</param>
        /// <returns>True if signature is valid, false otherwise</returns>
        public bool VerifySignature(ECDsa publicKey)
        {
            try
            {
                var dataToVerify = GetDataToSign();
                var signature = Convert.FromBase64String(Signature);
                return publicKey.VerifyData(dataToVerify, signature, HashAlgorithmName.SHA256);
            }
            catch
            {
                return false;
            }
        }

        private byte[] GetDataToSign()
        {
            var data = $"{Email}:{ProductId}:{HardwareFingerprint}:{Timestamp:O}:{Nonce}:{ClientVersion}";
            return Encoding.UTF8.GetBytes(data);
        }
    }

    /// <summary>
    /// Additional metadata about the activation request
    /// </summary>
    public class ActivationMetadata
    {
        /// <summary>
        /// Operating system information
        /// </summary>
        public string OsInfo { get; set; } = string.Empty;

        /// <summary>
        /// Machine name
        /// </summary>
        public string MachineName { get; set; } = string.Empty;

        /// <summary>
        /// User's locale information
        /// </summary>
        public string Locale { get; set; } = string.Empty;

        /// <summary>
        /// Installation path of the software
        /// </summary>
        public string InstallPath { get; set; } = string.Empty;

        /// <summary>
        /// First installation timestamp
        /// </summary>
        public DateTime FirstInstalled { get; set; }

        /// <summary>
        /// Number of activation attempts
        /// </summary>
        public int ActivationAttempts { get; set; }
    }
}
