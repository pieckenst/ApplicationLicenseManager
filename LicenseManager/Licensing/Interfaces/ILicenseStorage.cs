using System.Threading.Tasks;

namespace LicenseManager
{
    /// <summary>
    /// Interface for storing and retrieving license information
    /// </summary>
    public interface ILicenseStorage
    {
        /// <summary>
        /// Gets the current license information
        /// </summary>
        /// <returns>The current license information or null if not found</returns>
        Task<LicenseInfo?> GetLicenseInfo();

        /// <summary>
        /// Stores new license information
        /// </summary>
        /// <param name="license">The license information to store</param>
        Task StoreLicense(LicenseInfo license);

        /// <summary>
        /// Validates a license key format and authenticity
        /// </summary>
        /// <param name="activationKey">The activation key to validate</param>
        /// <returns>True if the license is valid, false otherwise</returns>
        Task<bool> ValidateLicense(string activationKey);

        /// <summary>
        /// Updates existing license information
        /// </summary>
        /// <param name="license">The updated license information</param>
        Task UpdateLicense(LicenseInfo license);

        /// <summary>
        /// Removes the current license information
        /// </summary>
        Task RemoveLicense();

        /// <summary>
        /// Checks if a license exists in storage
        /// </summary>
        /// <returns>True if a license exists, false otherwise</returns>
        Task<bool> LicenseExists();

        /// <summary>
        /// Gets the license history for auditing purposes
        /// </summary>
        /// <returns>Array of historical license information</returns>
        Task<LicenseInfo[]> GetLicenseHistory();
    }
}
