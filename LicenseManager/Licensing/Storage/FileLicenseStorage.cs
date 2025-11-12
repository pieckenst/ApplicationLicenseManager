using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace LicenseManager
{
    /// <summary>
    /// File-based implementation of license storage with encryption
    /// </summary>
    public class FileLicenseStorage : ILicenseStorage
    {
        private readonly string _storageDirectory;
        private readonly string _licenseFile;
        private readonly string _historyFile;
        private readonly string _encryptionKey;
        private readonly ILogger<FileLicenseStorage> _logger;
        private static readonly object _fileLock = new object();

        /// <summary>
        /// Initializes a new instance of the FileLicenseStorage class
        /// </summary>
        /// <param name="storageDirectory">Directory to store license files</param>
        /// <param name="encryptionKey">Key used for encrypting license data</param>
        /// <param name="logger">Logger for diagnostic information</param>
        public FileLicenseStorage(
            string storageDirectory,
            string encryptionKey,
            ILogger<FileLicenseStorage> logger)
        {
            _storageDirectory = storageDirectory ?? throw new ArgumentNullException(nameof(storageDirectory));
            _encryptionKey = encryptionKey ?? throw new ArgumentNullException(nameof(encryptionKey));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));

            // Ensure storage directory exists
            Directory.CreateDirectory(_storageDirectory);

            _licenseFile = Path.Combine(_storageDirectory, "license.dat");
            _historyFile = Path.Combine(_storageDirectory, "history.dat");
        }

        /// <inheritdoc/>
        public async Task<LicenseInfo?> GetLicenseInfo()
        {
            try
            {
                if (!File.Exists(_licenseFile))
                {
                    _logger.LogDebug("License file not found");
                    return null;
                }

                var encryptedData = await File.ReadAllTextAsync(_licenseFile);
                var decryptedJson = DecryptData(encryptedData);
                var license = JsonSerializer.Deserialize<LicenseInfo>(decryptedJson);

                if (license == null)
                {
                    _logger.LogWarning("Failed to deserialize license data");
                    return null;
                }

                if (!license.Validate())
                {
                    _logger.LogWarning("License data validation failed");
                    return null;
                }

                return license;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to read license information");
                return null;
            }
        }

        /// <inheritdoc/>
        public async Task StoreLicense(LicenseInfo license)
        {
            if (license == null)
                throw new ArgumentNullException(nameof(license));

            if (!license.Validate())
                throw new ArgumentException("Invalid license data", nameof(license));

            try
            {
                var json = JsonSerializer.Serialize(license);
                var encryptedData = EncryptData(json);

                // Use a lock to prevent concurrent file access
                lock (_fileLock)
                {
                    // Write to a temporary file first
                    var tempFile = Path.GetTempFileName();
                    File.WriteAllText(tempFile, encryptedData);

                    // Move the temporary file to replace the actual file
                    File.Move(tempFile, _licenseFile, true);
                }

                // Add to history
                await AddToHistory(license);

                _logger.LogInformation("License stored successfully");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to store license");
                throw;
            }
        }

        /// <inheritdoc/>
        public async Task<bool> ValidateLicense(string activationKey)
        {
            try
            {
                var license = await GetLicenseInfo();
                if (license == null)
                    return false;

                return license.ActivationKey == activationKey;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "License validation failed");
                return false;
            }
        }

        /// <inheritdoc/>
        public async Task UpdateLicense(LicenseInfo license)
        {
            await StoreLicense(license);
        }

        /// <inheritdoc/>
        public async Task RemoveLicense()
        {
            try
            {
                if (File.Exists(_licenseFile))
                {
                    File.Delete(_licenseFile);
                    _logger.LogInformation("License file removed");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to remove license");
                throw;
            }
        }

        /// <inheritdoc/>
        public async Task<bool> LicenseExists()
        {
            return File.Exists(_licenseFile);
        }

        /// <inheritdoc/>
        public async Task<LicenseInfo[]> GetLicenseHistory()
        {
            try
            {
                if (!File.Exists(_historyFile))
                    return Array.Empty<LicenseInfo>();

                var encryptedData = await File.ReadAllTextAsync(_historyFile);
                var decryptedJson = DecryptData(encryptedData);
                var history = JsonSerializer.Deserialize<List<LicenseInfo>>(decryptedJson);

                return history?.ToArray() ?? Array.Empty<LicenseInfo>();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to read license history");
                return Array.Empty<LicenseInfo>();
            }
        }

        private async Task AddToHistory(LicenseInfo license)
        {
            try
            {
                var history = new List<LicenseInfo>();

                if (File.Exists(_historyFile))
                {
                    var encryptedData = await File.ReadAllTextAsync(_historyFile);
                    var decryptedJson = DecryptData(encryptedData);
                    history = JsonSerializer.Deserialize<List<LicenseInfo>>(decryptedJson) ?? new List<LicenseInfo>();
                }

                history.Add(license);

                var json = JsonSerializer.Serialize(history);
                var encryptedHistory = EncryptData(json);

                lock (_fileLock)
                {
                    var tempFile = Path.GetTempFileName();
                    File.WriteAllText(tempFile, encryptedHistory);
                    File.Move(tempFile, _historyFile, true);
                }

                _logger.LogDebug("License added to history");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to add license to history");
                // Don't throw here as this is a non-critical operation
            }
        }

        private string EncryptData(string data)
        {
            try
            {
                var key = GetEncryptionKey();
                var iv = new byte[16];
                using var rng = new RNGCryptoServiceProvider();
                rng.GetBytes(iv);

                using var aes = Aes.Create();
                aes.Key = key;
                aes.IV = iv;

                using var encryptor = aes.CreateEncryptor();
                var dataBytes = Encoding.UTF8.GetBytes(data);

                using var msEncrypt = new MemoryStream();
                // Write IV first
                msEncrypt.Write(iv, 0, iv.Length);

                using (var csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
                using (var swEncrypt = new StreamWriter(csEncrypt))
                {
                    swEncrypt.Write(data);
                }

                var encryptedData = msEncrypt.ToArray();
                return Convert.ToBase64String(encryptedData);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Encryption failed");
                throw;
            }
        }

        private string DecryptData(string encryptedData)
        {
            try
            {
                var key = GetEncryptionKey();
                var fullCipher = Convert.FromBase64String(encryptedData);

                // Extract IV from the beginning
                var iv = new byte[16];
                Array.Copy(fullCipher, 0, iv, 0, iv.Length);

                using var aes = Aes.Create();
                aes.Key = key;
                aes.IV = iv;

                using var decryptor = aes.CreateDecryptor();
                using var msDecrypt = new MemoryStream(fullCipher, iv.Length, fullCipher.Length - iv.Length);
                using var csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read);
                using var srDecrypt = new StreamReader(csDecrypt);

                return srDecrypt.ReadToEnd();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Decryption failed");
                throw;
            }
        }

        private byte[] GetEncryptionKey()
        {
            using var sha256 = SHA256.Create();
            return sha256.ComputeHash(Encoding.UTF8.GetBytes(_encryptionKey));
        }
    }
} 