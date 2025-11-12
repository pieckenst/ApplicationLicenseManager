using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace LicenseManager
{
    /// <summary>
    /// Registry-based implementation of license storage with encryption
    /// </summary>
    public class RegistryLicenseStorage : ILicenseStorage
    {
        private const string RegistryKeyPath = @"SOFTWARE\LicenseManager";
        private const string LicenseValueName = "LicenseData";
        private const string HistoryValueName = "LicenseHistory";

        private readonly string _encryptionKey;
        private readonly ILogger<RegistryLicenseStorage> _logger;
        private static readonly object _registryLock = new object();

        /// <summary>
        /// Initializes a new instance of the RegistryLicenseStorage class
        /// </summary>
        /// <param name="encryptionKey">Key used for encrypting license data</param>
        /// <param name="logger">Logger for diagnostic information</param>
        public RegistryLicenseStorage(string encryptionKey, ILogger<RegistryLicenseStorage> logger)
        {
            _encryptionKey = encryptionKey ?? throw new ArgumentNullException(nameof(encryptionKey));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));

            // Ensure registry key exists
            using var key = Registry.LocalMachine.CreateSubKey(RegistryKeyPath);
        }

        /// <inheritdoc/>
        public async Task<LicenseInfo?> GetLicenseInfo()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath);
                if (key == null)
                {
                    _logger.LogDebug("Registry key not found");
                    return null;
                }

                var encryptedData = key.GetValue(LicenseValueName) as string;
                if (string.IsNullOrEmpty(encryptedData))
                {
                    _logger.LogDebug("No license data found in registry");
                    return null;
                }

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
                _logger.LogError(ex, "Failed to read license information from registry");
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

                lock (_registryLock)
                {
                    using var key = Registry.LocalMachine.CreateSubKey(RegistryKeyPath);
                    key.SetValue(LicenseValueName, encryptedData, RegistryValueKind.String);
                }

                await AddToHistory(license);
                _logger.LogInformation("License stored successfully in registry");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to store license in registry");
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
                lock (_registryLock)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath, true);
                    if (key != null)
                    {
                        key.DeleteValue(LicenseValueName, false);
                        _logger.LogInformation("License data removed from registry");
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to remove license from registry");
                throw;
            }
        }

        /// <inheritdoc/>
        public async Task<bool> LicenseExists()
        {
            using var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath);
            return key?.GetValue(LicenseValueName) != null;
        }

        /// <inheritdoc/>
        public async Task<LicenseInfo[]> GetLicenseHistory()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath);
                if (key == null)
                    return Array.Empty<LicenseInfo>();

                var encryptedData = key.GetValue(HistoryValueName) as string;
                if (string.IsNullOrEmpty(encryptedData))
                    return Array.Empty<LicenseInfo>();

                var decryptedJson = DecryptData(encryptedData);
                var history = JsonSerializer.Deserialize<List<LicenseInfo>>(decryptedJson);

                return history?.ToArray() ?? Array.Empty<LicenseInfo>();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to read license history from registry");
                return Array.Empty<LicenseInfo>();
            }
        }

        private async Task AddToHistory(LicenseInfo license)
        {
            try
            {
                var history = new List<LicenseInfo>();

                using (var key = Registry.LocalMachine.OpenSubKey(RegistryKeyPath))
                {
                    if (key != null)
                    {
                        var encryptedData = key.GetValue(HistoryValueName) as string;
                        if (!string.IsNullOrEmpty(encryptedData))
                        {
                            var decryptedJson = DecryptData(encryptedData);
                            history = JsonSerializer.Deserialize<List<LicenseInfo>>(decryptedJson) ?? new List<LicenseInfo>();
                        }
                    }
                }

                history.Add(license);

                var json = JsonSerializer.Serialize(history);
                var encryptedHistory = EncryptData(json);

                lock (_registryLock)
                {
                    using var key = Registry.LocalMachine.CreateSubKey(RegistryKeyPath);
                    key.SetValue(HistoryValueName, encryptedHistory, RegistryValueKind.String);
                }

                _logger.LogDebug("License added to history in registry");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to add license to history in registry");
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