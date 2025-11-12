using System;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace LicenseManager
{
    /// <summary>
    /// Factory for creating license storage implementations
    /// </summary>
    public class LicenseStorageFactory
    {
        private readonly IConfiguration _configuration;
        private readonly ILoggerFactory _loggerFactory;

        /// <summary>
        /// Initializes a new instance of the LicenseStorageFactory class
        /// </summary>
        /// <param name="configuration">Configuration for storage settings</param>
        /// <param name="loggerFactory">Factory for creating loggers</param>
        public LicenseStorageFactory(IConfiguration configuration, ILoggerFactory loggerFactory)
        {
            _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
            _loggerFactory = loggerFactory ?? throw new ArgumentNullException(nameof(loggerFactory));
        }

        /// <summary>
        /// Creates an appropriate license storage implementation based on the current environment
        /// </summary>
        /// <returns>An implementation of ILicenseStorage</returns>
        public ILicenseStorage CreateStorage()
        {
            var encryptionKey = _configuration["LicenseStorage:EncryptionKey"] 
                ?? throw new InvalidOperationException("Storage encryption key not configured");

            // Create appropriate logger for storage implementation
            var logger = _loggerFactory.CreateLogger("LicenseStorage");

            // If running on Windows and registry storage is enabled, use registry storage
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && 
                bool.TryParse(_configuration["LicenseStorage:UseRegistry"], out bool useRegistry) && 
                useRegistry)
            {
                return new RegistryLicenseStorage(
                    encryptionKey,
                    _loggerFactory.CreateLogger<RegistryLicenseStorage>());
            }

            // Default to file-based storage
            var storageDirectory = _configuration["LicenseStorage:Directory"] 
                ?? throw new InvalidOperationException("Storage directory not configured");

            return new FileLicenseStorage(
                storageDirectory,
                encryptionKey,
                _loggerFactory.CreateLogger<FileLicenseStorage>());
        }
    }
} 