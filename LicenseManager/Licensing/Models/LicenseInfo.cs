using System;
using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace LicenseManager
{
    /// <summary>
    /// Represents comprehensive license information for the software
    /// </summary>
    public class LicenseInfo
    {
        /// <summary>
        /// The activation key for the license
        /// </summary>
        [Required(ErrorMessage = "Activation key is required")]
        public string ActivationKey { get; set; } = string.Empty;

        /// <summary>
        /// The product ID this license is for
        /// </summary>
        [Required(ErrorMessage = "Product ID is required")]
        public string ProductId { get; set; } = string.Empty;

        /// <summary>
        /// Email address associated with the license
        /// </summary>
        [Required(ErrorMessage = "Email is required")]
        [EmailAddress(ErrorMessage = "Invalid email address")]
        public string Email { get; set; } = string.Empty;

        /// <summary>
        /// Whether this is a temporary license
        /// </summary>
        public bool IsTemporary { get; set; }

        /// <summary>
        /// The type of license
        /// </summary>
        [Required(ErrorMessage = "License type is required")]
        [JsonConverter(typeof(JsonStringEnumConverter))]
        public LicenseType Type { get; set; }

        /// <summary>
        /// When the license was issued
        /// </summary>
        [Required(ErrorMessage = "Issue date is required")]
        public DateTime IssueDate { get; set; }

        /// <summary>
        /// When the license expires
        /// </summary>
        [Required(ErrorMessage = "Expiration date is required")]
        public DateTime ExpirationDate { get; set; }

        /// <summary>
        /// Hardware fingerprint associated with this license
        /// </summary>
        [Required(ErrorMessage = "Hardware fingerprint is required")]
        public string HardwareFingerprint { get; set; } = string.Empty;

        /// <summary>
        /// Maximum number of concurrent activations allowed
        /// </summary>
        public int MaxConcurrentActivations { get; set; } = 1;

        /// <summary>
        /// Current number of active installations
        /// </summary>
        public int ActiveInstallations { get; set; }

        /// <summary>
        /// Features enabled by this license
        /// </summary>
        public LicenseFeatures Features { get; set; } = new LicenseFeatures();

        /// <summary>
        /// License restrictions and limitations
        /// </summary>
        public LicenseRestrictions Restrictions { get; set; } = new LicenseRestrictions();

        /// <summary>
        /// Audit trail of license usage and modifications
        /// </summary>
        public LicenseAuditInfo AuditInfo { get; set; } = new LicenseAuditInfo();

        /// <summary>
        /// Digital signature of the license data
        /// </summary>
        public string Signature { get; set; } = string.Empty;

        /// <summary>
        /// Validates the license information
        /// </summary>
        /// <returns>True if valid, false otherwise</returns>
        public bool Validate()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(ActivationKey))
                    return false;

                if (string.IsNullOrWhiteSpace(ProductId))
                    return false;

                if (string.IsNullOrWhiteSpace(Email) || !new EmailAddressAttribute().IsValid(Email))
                    return false;

                if (string.IsNullOrWhiteSpace(HardwareFingerprint))
                    return false;

                if (IssueDate == default || ExpirationDate == default)
                    return false;

                if (IssueDate > DateTime.UtcNow)
                    return false;

                if (MaxConcurrentActivations < 1)
                    return false;

                if (ActiveInstallations > MaxConcurrentActivations)
                    return false;

                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Checks if the license has expired
        /// </summary>
        /// <returns>True if expired, false otherwise</returns>
        public bool IsExpired() => DateTime.UtcNow > ExpirationDate;

        /// <summary>
        /// Checks if the license can be activated on another machine
        /// </summary>
        /// <returns>True if activation is allowed, false otherwise</returns>
        public bool CanActivate() => ActiveInstallations < MaxConcurrentActivations;
    }

    /// <summary>
    /// Type of license
    /// </summary>
    public enum LicenseType
    {
        /// <summary>
        /// Trial license with limited features
        /// </summary>
        Trial,

        /// <summary>
        /// Standard single-user license
        /// </summary>
        Standard,

        /// <summary>
        /// Professional license with advanced features
        /// </summary>
        Professional,

        /// <summary>
        /// Enterprise license with all features
        /// </summary>
        Enterprise,

        /// <summary>
        /// Custom license type
        /// </summary>
        Custom
    }

    /// <summary>
    /// Features enabled by the license
    /// </summary>
    public class LicenseFeatures
    {
        /// <summary>
        /// Basic features enabled
        /// </summary>
        public bool BasicFeatures { get; set; } = true;

        /// <summary>
        /// Advanced features enabled
        /// </summary>
        public bool AdvancedFeatures { get; set; }

        /// <summary>
        /// Premium features enabled
        /// </summary>
        public bool PremiumFeatures { get; set; }

        /// <summary>
        /// API access enabled
        /// </summary>
        public bool ApiAccess { get; set; }

        /// <summary>
        /// Custom features enabled
        /// </summary>
        public string[] CustomFeatures { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// License restrictions and limitations
    /// </summary>
    public class LicenseRestrictions
    {
        /// <summary>
        /// Maximum number of users
        /// </summary>
        public int MaxUsers { get; set; }

        /// <summary>
        /// Maximum number of projects
        /// </summary>
        public int MaxProjects { get; set; }

        /// <summary>
        /// Maximum storage space in MB
        /// </summary>
        public long MaxStorageSpace { get; set; }

        /// <summary>
        /// Maximum API calls per day
        /// </summary>
        public int MaxApiCalls { get; set; }

        /// <summary>
        /// Geographic restrictions
        /// </summary>
        public string[] AllowedRegions { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// Audit information for the license
    /// </summary>
    public class LicenseAuditInfo
    {
        /// <summary>
        /// When the license was first activated
        /// </summary>
        public DateTime FirstActivation { get; set; }

        /// <summary>
        /// Last time the license was validated
        /// </summary>
        public DateTime LastValidation { get; set; }

        /// <summary>
        /// Number of validation attempts
        /// </summary>
        public int ValidationAttempts { get; set; }

        /// <summary>
        /// History of hardware fingerprints used
        /// </summary>
        public string[] HardwareFingerprintHistory { get; set; } = Array.Empty<string>();

        /// <summary>
        /// History of modifications to the license
        /// </summary>
        public LicenseModification[] ModificationHistory { get; set; } = Array.Empty<LicenseModification>();
    }

    /// <summary>
    /// Record of a license modification
    /// </summary>
    public class LicenseModification
    {
        /// <summary>
        /// When the modification occurred
        /// </summary>
        public DateTime Timestamp { get; set; }

        /// <summary>
        /// Type of modification
        /// </summary>
        public string ModificationType { get; set; } = string.Empty;

        /// <summary>
        /// Previous value
        /// </summary>
        public string? PreviousValue { get; set; }

        /// <summary>
        /// New value
        /// </summary>
        public string? NewValue { get; set; }

        /// <summary>
        /// Reason for the modification
        /// </summary>
        public string Reason { get; set; } = string.Empty;
    }
}
