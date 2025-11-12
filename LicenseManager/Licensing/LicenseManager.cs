using System;
using System.Threading.Tasks;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Collections.Generic;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace LicenseManager
{
    /// <summary>
    /// Manages software licensing, activation and validation with enhanced security
    /// </summary>
    public class LicenseManager : IDisposable
    {
        private readonly string _productId;
        private readonly HardwareInfo _hardwareInfo;
        private readonly KeyGenerator _keyGenerator;
        private readonly ILicenseStorage _storage;
        private readonly ILogger<LicenseManager> _logger;
        private readonly IConfiguration _configuration;
        private readonly HttpClient _httpClient;
        private readonly ECDsa _ecdsaKey;
        private bool _disposed;

        /// <summary>
        /// Initializes a new instance of the LicenseManager class
        /// </summary>
        public LicenseManager(
            string productId,
            ILicenseStorage storage,
            ILogger<LicenseManager> logger,
            IConfiguration configuration,
            HttpClient? httpClient = null)
        {
            _productId = productId ?? throw new ArgumentNullException(nameof(productId));
            _storage = storage ?? throw new ArgumentNullException(nameof(storage));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
            _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
            _hardwareInfo = new HardwareInfo(new LoggerWrapper<HardwareInfo>(logger));
            _keyGenerator = new KeyGenerator();
            _httpClient = httpClient ?? new HttpClient();
            _ecdsaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            // Configure HTTP client
            _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            _httpClient.DefaultRequestHeaders.Add("User-Agent", $"LicenseManager/{GetType().Assembly.GetName().Version}");
            _httpClient.Timeout = TimeSpan.FromSeconds(30);
        }

        /// <summary>
        /// Activates the software online using the provided email
        /// </summary>
        /// <param name="email">User's email address</param>
        /// <param name="metadata">Optional activation metadata</param>
        /// <returns>Activation result containing success status and activation key</returns>
        public async Task<ActivationResult> ActivateOnline(string email, ActivationMetadata? metadata = null)
        {
            try
            {
                _logger.LogInformation("Starting online activation for email: {Email}", email);

                var activationToken = new ActivationToken
                {
                    Email = email,
                    ProductId = _productId,
                    HardwareFingerprint = _hardwareInfo.GetSystemFingerprint(),
                    Timestamp = DateTime.UtcNow,
                    Nonce = GenerateNonce(),
                    ClientVersion = GetType().Assembly.GetName().Version?.ToString() ?? "1.0.0",
                    Metadata = metadata ?? new ActivationMetadata
                    {
                        OsInfo = Environment.OSVersion.ToString(),
                        MachineName = Environment.MachineName,
                        Locale = System.Globalization.CultureInfo.CurrentCulture.Name,
                        InstallPath = AppDomain.CurrentDomain.BaseDirectory,
                        FirstInstalled = DateTime.UtcNow
                    }
                };

                // Sign the token
                activationToken.Sign(_ecdsaKey);

                var (encrypted, hash) = await EncryptActivationToken(activationToken);
                var activationServerUrl = _configuration["ActivationServer:Url"] 
                    ?? throw new InvalidOperationException("Activation server URL not configured");

                _logger.LogDebug("Sending activation request to {Url}", activationServerUrl);

                var response = await _httpClient.PostAsync(
                    activationServerUrl,
                    new StringContent(
                        JsonSerializer.Serialize(new { Token = encrypted, Hash = hash }),
                        Encoding.UTF8,
                        "application/json"
                    )
                );

                if (response.IsSuccessStatusCode)
                {
                    var responseContent = await response.Content.ReadAsStringAsync();
                    var activationResponse = JsonSerializer.Deserialize<ActivationResponse>(responseContent);

                    if (activationResponse?.Success == true && !string.IsNullOrEmpty(activationResponse.ActivationKey))
                    {
                        var license = new LicenseInfo
                        {
                            ActivationKey = activationResponse.ActivationKey,
                            ProductId = _productId,
                            Email = email,
                            IsTemporary = false,
                            Type = LicenseType.Standard,
                            IssueDate = DateTime.UtcNow,
                            ExpirationDate = DateTime.UtcNow.AddYears(1),
                            HardwareFingerprint = activationToken.HardwareFingerprint,
                            MaxConcurrentActivations = 1,
                            ActiveInstallations = 1,
                            Features = new LicenseFeatures
                            {
                                BasicFeatures = true,
                                AdvancedFeatures = false,
                                PremiumFeatures = false,
                                ApiAccess = false
                            },
                            AuditInfo = new LicenseAuditInfo
                            {
                                FirstActivation = DateTime.UtcNow,
                                LastValidation = DateTime.UtcNow,
                                ValidationAttempts = 0,
                                HardwareFingerprintHistory = new[] { activationToken.HardwareFingerprint }
                            }
                        };

                        await _storage.StoreLicense(license);

                        _logger.LogInformation("Online activation successful");
                        return new ActivationResult { Success = true, Key = activationResponse.ActivationKey };
                    }

                    _logger.LogWarning("Invalid activation response received");
                    return await ActivateOffline();
                }

                _logger.LogWarning("Activation server returned status code: {StatusCode}", response.StatusCode);
                return await ActivateOffline();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Online activation failed");
                return await ActivateOffline();
            }
        }

        /// <summary>
        /// Activates the software offline with a temporary key
        /// </summary>
        /// <returns>Activation result containing success status and temporary key</returns>
        public async Task<ActivationResult> ActivateOffline()
        {
            try
            {
                _logger.LogInformation("Starting offline activation");

                var fingerprint = _hardwareInfo.GetSystemFingerprint();
                var tempKey = _keyGenerator.GenerateKey(_productId, fingerprint);

                var license = new LicenseInfo
                {
                    ActivationKey = tempKey,
                    ProductId = _productId,
                    IsTemporary = true,
                    Type = LicenseType.Trial,
                    IssueDate = DateTime.UtcNow,
                    ExpirationDate = DateTime.UtcNow.AddDays(10),
                    HardwareFingerprint = fingerprint,
                    MaxConcurrentActivations = 1,
                    ActiveInstallations = 1,
                    Features = new LicenseFeatures
                    {
                        BasicFeatures = true,
                        AdvancedFeatures = false,
                        PremiumFeatures = false,
                        ApiAccess = false
                    },
                    Restrictions = new LicenseRestrictions
                    {
                        MaxUsers = 1,
                        MaxProjects = 2,
                        MaxStorageSpace = 100, // 100 MB
                        MaxApiCalls = 100
                    },
                    AuditInfo = new LicenseAuditInfo
                    {
                        FirstActivation = DateTime.UtcNow,
                        LastValidation = DateTime.UtcNow,
                        ValidationAttempts = 0,
                        HardwareFingerprintHistory = new[] { fingerprint }
                    }
                };

                await _storage.StoreLicense(license);

                _logger.LogInformation("Offline activation successful with temporary key");
                return new ActivationResult { Success = true, Key = tempKey, IsTemporary = true };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Offline activation failed");
                return new ActivationResult 
                { 
                    Success = false, 
                    ErrorMessage = "Failed to generate temporary license" 
                };
            }
        }

        /// <summary>
        /// Validates the current license
        /// </summary>
        /// <returns>True if license is valid, false otherwise</returns>
        public async Task<bool> ValidateLicense()
        {
            try
            {
                var license = await _storage.GetLicenseInfo();
                if (license == null)
                {
                    _logger.LogWarning("No license found");
                    return false;
                }

                // Update validation attempts
                license.AuditInfo.ValidationAttempts++;
                license.AuditInfo.LastValidation = DateTime.UtcNow;

                // Verify hardware fingerprint
                var currentFingerprint = _hardwareInfo.GetSystemFingerprint();
                if (!_hardwareInfo.ValidateHardware(license.HardwareFingerprint))
                {
                    _logger.LogWarning("Hardware fingerprint mismatch");
                    
                    // Add to fingerprint history
                    var history = new List<string>(license.AuditInfo.HardwareFingerprintHistory)
                    {
                        currentFingerprint
                    };
                    license.AuditInfo.HardwareFingerprintHistory = history.ToArray();
                    
                    await _storage.UpdateLicense(license);
                    return false;
                }

                // Check expiration
                if (license.IsExpired())
                {
                    _logger.LogWarning("License has expired");
                    return false;
                }

                // Validate key format and signature
                if (!_keyGenerator.ValidateKey(license.ActivationKey, license.ProductId, license.HardwareFingerprint))
                {
                    _logger.LogWarning("Invalid license key");
                    return false;
                }

                // Update license info
                await _storage.UpdateLicense(license);

                _logger.LogInformation("License validation successful");
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "License validation failed");
                return false;
            }
        }

        /// <summary>
        /// Deactivates the current license
        /// </summary>
        public async Task DeactivateLicense()
        {
            try
            {
                var license = await _storage.GetLicenseInfo();
                if (license != null)
                {
                    license.ActiveInstallations--;
                    if (license.ActiveInstallations <= 0)
                    {
                        await _storage.RemoveLicense();
                    }
                    else
                    {
                        await _storage.UpdateLicense(license);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to deactivate license");
                throw;
            }
        }

        private async Task<(string encrypted, string hash)> EncryptActivationToken(ActivationToken token)
        {
            try
            {
                var jsonToken = JsonSerializer.Serialize(token);
                using var sha256 = SHA256.Create();
                var inputBytes = Encoding.UTF8.GetBytes(jsonToken);
                var hashBytes = sha256.ComputeHash(inputBytes);
                var hash = BitConverter.ToString(hashBytes).Replace("-", "").ToLower();

                // Use first 32 chars of hash as key
                var keyBytes = Encoding.UTF8.GetBytes(hash.Substring(0, 32));
                var dataBytes = Encoding.UTF8.GetBytes(jsonToken);

                // Use AES encryption
                using var aes = Aes.Create();
                aes.Key = keyBytes;
                aes.GenerateIV();

                using var encryptor = aes.CreateEncryptor();
                var encryptedBytes = encryptor.TransformFinalBlock(dataBytes, 0, dataBytes.Length);

                // Combine IV and encrypted data
                var combined = new byte[aes.IV.Length + encryptedBytes.Length];
                Buffer.BlockCopy(aes.IV, 0, combined, 0, aes.IV.Length);
                Buffer.BlockCopy(encryptedBytes, 0, combined, aes.IV.Length, encryptedBytes.Length);

                return (Convert.ToBase64String(combined), hash);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to encrypt activation token");
                throw;
            }
        }

        private string GenerateNonce()
        {
            var nonceBytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(nonceBytes);
            }
            return Convert.ToBase64String(nonceBytes);
        }

        /// <summary>
        /// Disposes of managed resources
        /// </summary>
        public void Dispose()
        {
            if (!_disposed)
            {
                _ecdsaKey.Dispose();
                _httpClient.Dispose();
                _disposed = true;
            }
        }
    }

    /// <summary>
    /// Simple logger wrapper to handle type conversion
    /// </summary>
    internal class LoggerWrapper<T> : ILogger<T>
    {
        private readonly Microsoft.Extensions.Logging.ILogger _logger;

        public LoggerWrapper(Microsoft.Extensions.Logging.ILogger logger)
        {
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => _logger.BeginScope(state);
        public bool IsEnabled(LogLevel logLevel) => _logger.IsEnabled(logLevel);
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => _logger.Log(logLevel, eventId, state, exception, formatter);
    }

    /// <summary>
    /// Response from the activation server
    /// </summary>
    public class ActivationResponse
    {
        /// <summary>
        /// Whether the activation was successful
        /// </summary>
        public bool Success { get; set; }

        /// <summary>
        /// The activation key if successful
        /// </summary>
        public string? ActivationKey { get; set; }

        /// <summary>
        /// Error message if activation failed
        /// </summary>
        public string? Error { get; set; }
    }
}
