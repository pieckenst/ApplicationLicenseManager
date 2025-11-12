using System;
using System.Security.Cryptography;
using System.Text;
using System.Runtime.InteropServices;
using System.Management;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using Microsoft.Extensions.Logging;

namespace LicenseManager
{
    /// <summary>
    /// Collects and processes hardware information for system fingerprinting with enhanced security
    /// </summary>
    public class HardwareInfo
    {
        private readonly ILogger<HardwareInfo>? _logger;
        private readonly Dictionary<string, string> _cachedFingerprints = new();
        private readonly object _cacheLock = new();
        private DateTime _lastUpdateTime = DateTime.MinValue;
        private const int CacheValidityMinutes = 5;

        /// <summary>
        /// Initializes a new instance of the HardwareInfo class
        /// </summary>
        /// <param name="logger">Optional logger for diagnostic information</param>
        public HardwareInfo(ILogger<HardwareInfo>? logger = null)
        {
            _logger = logger;
        }

        /// <summary>
        /// Generates a unique system fingerprint based on hardware information
        /// </summary>
        /// <param name="useCache">Whether to use cached fingerprint if available</param>
        /// <returns>Base64 encoded hardware fingerprint</returns>
        public string GetSystemFingerprint(bool useCache = true)
        {
            try
            {
                lock (_cacheLock)
                {
                    // Check cache validity
                    if (useCache && _cachedFingerprints.Count > 0 && 
                        DateTime.UtcNow.Subtract(_lastUpdateTime).TotalMinutes < CacheValidityMinutes)
                    {
                        var primaryFingerprint = _cachedFingerprints.First().Value;
                        _logger?.LogDebug("Using cached hardware fingerprint");
                        return primaryFingerprint;
                    }

                    var components = new List<string>();
                    var fingerprintBuilder = new StringBuilder();

                    if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    {
                        CollectWindowsHardwareInfo(components);
                    }
                    else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
                    {
                        CollectLinuxHardwareInfo(components);
                    }
                    else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                    {
                        CollectMacHardwareInfo(components);
                    }
                    else
                    {
                        CollectGenericHardwareInfo(components);
                    }

                    // Add system-independent identifiers
                    components.Add($"Machine:{Environment.MachineName}");
                    components.Add($"OSVer:{Environment.OSVersion}");
                    components.Add($"Proc:{Environment.ProcessorCount}");

                    // Sort components for consistent ordering
                    components.Sort();

                    // Generate multiple fingerprints with different component combinations
                    var fingerprints = GenerateMultipleFingerprints(components);

                    // Store fingerprints in cache
                    _cachedFingerprints.Clear();
                    foreach (var (key, value) in fingerprints)
                    {
                        _cachedFingerprints[key] = value;
                    }
                    _lastUpdateTime = DateTime.UtcNow;

                    _logger?.LogDebug("Generated {Count} hardware fingerprints from {ComponentCount} components", 
                        fingerprints.Count, components.Count);

                    // Return primary fingerprint
                    return fingerprints.First().Value;
                }
            }
            catch (Exception ex)
            {
                _logger?.LogError(ex, "Failed to generate system fingerprint");
                throw new InvalidOperationException("Failed to generate system fingerprint", ex);
            }
        }

        /// <summary>
        /// Validates if the current hardware matches a stored fingerprint
        /// </summary>
        /// <param name="storedFingerprint">Previously generated fingerprint</param>
        /// <returns>True if hardware matches, false otherwise</returns>
        public bool ValidateHardware(string storedFingerprint)
        {
            try
            {
                // Generate current fingerprints without using cache
                var currentFingerprints = new HashSet<string>(
                    _cachedFingerprints.Count > 0 ? 
                    _cachedFingerprints.Values : 
                    GenerateMultipleFingerprints(GetCurrentComponents()).Values
                );

                // Check if stored fingerprint matches any current fingerprint
                return currentFingerprints.Contains(storedFingerprint);
            }
            catch (Exception ex)
            {
                _logger?.LogError(ex, "Hardware validation failed");
                return false;
            }
        }

        private void CollectWindowsHardwareInfo(List<string> components)
        {
            _logger?.LogDebug("Collecting Windows hardware information");

            // CPU Information
            CollectWmiInfo("Win32_Processor", components, new Dictionary<string, string>
            {
                ["ProcessorId"] = "CPU",
                ["Name"] = "CPUName",
                ["NumberOfCores"] = "CPUCores",
                ["MaxClockSpeed"] = "CPUSpeed",
                ["SocketDesignation"] = "CPUSocket"
            });

            // BIOS Information
            CollectWmiInfo("Win32_BIOS", components, new Dictionary<string, string>
            {
                ["SerialNumber"] = "BIOS",
                ["Version"] = "BIOSVer",
                ["Manufacturer"] = "BIOSMfg",
                ["ReleaseDate"] = "BIOSDate"
            });

            // Motherboard Information
            CollectWmiInfo("Win32_BaseBoard", components, new Dictionary<string, string>
            {
                ["SerialNumber"] = "MB",
                ["Product"] = "MBModel",
                ["Manufacturer"] = "MBMfg",
                ["Version"] = "MBVer"
            });

            // Memory Information
            CollectWmiInfo("Win32_PhysicalMemory", components, new Dictionary<string, string>
            {
                ["SerialNumber"] = "RAM",
                ["PartNumber"] = "RAMPart",
                ["Capacity"] = "RAMSize",
                ["Speed"] = "RAMSpeed"
            });

            // GPU Information
            CollectWmiInfo("Win32_VideoController", components, new Dictionary<string, string>
            {
                ["Name"] = "GPU",
                ["DriverVersion"] = "GPUDriver",
                ["AdapterRAM"] = "GPUMem",
                ["VideoProcessor"] = "GPUProc"
            });

            // Network Adapters
            CollectWmiInfo("Win32_NetworkAdapter", components, new Dictionary<string, string>
            {
                ["MACAddress"] = "MAC",
                ["Name"] = "NIC",
                ["DeviceID"] = "NICId",
                ["AdapterType"] = "NICType"
            }, "PhysicalAdapter=True");

            // Storage Devices
            CollectWmiInfo("Win32_DiskDrive", components, new Dictionary<string, string>
            {
                ["SerialNumber"] = "HDD",
                ["Model"] = "HDDModel",
                ["Size"] = "HDDSize",
                ["InterfaceType"] = "HDDType"
            });

            // TPM Information
            CollectWmiInfo("Win32_Tpm", components, new Dictionary<string, string>
            {
                ["ManufacturerId"] = "TPM",
                ["ManufacturerVersion"] = "TPMVer",
                ["SpecVersion"] = "TPMSpec"
            });

            // Operating System
            CollectWmiInfo("Win32_OperatingSystem", components, new Dictionary<string, string>
            {
                ["SerialNumber"] = "OS",
                ["Version"] = "OSVer",
                ["BuildNumber"] = "OSBuild",
                ["InstallDate"] = "OSInstall"
            });
        }

        private void CollectLinuxHardwareInfo(List<string> components)
        {
            _logger?.LogDebug("Collecting Linux hardware information");

            try
            {
                // CPU Info
                if (File.Exists("/proc/cpuinfo"))
                {
                    var cpuInfo = File.ReadAllText("/proc/cpuinfo");
                    components.Add($"CPU:{GetHashString(cpuInfo)}");
                }

                // System UUID
                if (File.Exists("/sys/class/dmi/id/product_uuid"))
                {
                    var uuid = File.ReadAllText("/sys/class/dmi/id/product_uuid").Trim();
                    components.Add($"UUID:{uuid}");
                }

                // Motherboard
                if (File.Exists("/sys/class/dmi/id/board_serial"))
                {
                    var mbSerial = File.ReadAllText("/sys/class/dmi/id/board_serial").Trim();
                    components.Add($"MB:{mbSerial}");
                }

                // Network Interfaces
                var networkPath = "/sys/class/net";
                if (Directory.Exists(networkPath))
                {
                    foreach (var dir in Directory.GetDirectories(networkPath))
                    {
                        var addressPath = Path.Combine(dir, "address");
                        if (File.Exists(addressPath))
                        {
                            var mac = File.ReadAllText(addressPath).Trim();
                            if (!string.IsNullOrEmpty(mac))
                            {
                                components.Add($"MAC:{mac}");
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Error collecting Linux hardware information");
            }
        }

        private void CollectMacHardwareInfo(List<string> components)
        {
            _logger?.LogDebug("Collecting macOS hardware information");
            // Add macOS specific hardware collection here
            CollectGenericHardwareInfo(components);
        }

        private void CollectGenericHardwareInfo(List<string> components)
        {
            _logger?.LogDebug("Collecting generic hardware information");

            components.Add($"Machine:{Environment.MachineName}");
            components.Add($"OS:{Environment.OSVersion}");
            components.Add($"Proc:{Environment.ProcessorCount}");
            components.Add($"User:{Environment.UserName}");
            components.Add($"Domain:{Environment.UserDomainName}");
            components.Add($"SystemDir:{Environment.SystemDirectory}");
        }

        private void CollectWmiInfo(string className, List<string> components, 
            Dictionary<string, string> properties, string condition = "")
        {
            try
            {
                var query = $"SELECT * FROM {className}";
                if (!string.IsNullOrEmpty(condition))
                {
                    query += $" WHERE {condition}";
                }

                using var searcher = new ManagementObjectSearcher(query);
                    foreach (ManagementObject obj in searcher.Get())
                {
                    foreach (var prop in properties)
                    {
                        try
                        {
                            var value = obj[prop.Key]?.ToString();
                            if (!string.IsNullOrEmpty(value))
                            {
                                components.Add($"{prop.Value}:{value}");
                            }
                        }
                        catch (Exception ex)
                        {
                            _logger?.LogTrace(ex, "Failed to get WMI property {Property} from {Class}",
                                prop.Key, className);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed to get WMI information for {Class}", className);
            }
        }

        private Dictionary<string, string> GenerateMultipleFingerprints(List<string> components)
        {
            var fingerprints = new Dictionary<string, string>();

            // Generate different combinations of components
            var subsets = new[]
            {
                components.Where(c => c.StartsWith("CPU") || c.StartsWith("MB") || c.StartsWith("BIOS")),
                components.Where(c => c.StartsWith("HDD") || c.StartsWith("GPU")),
                components.Where(c => c.StartsWith("RAM") || c.StartsWith("TPM")),
                components.Where(c => c.StartsWith("NIC") || c.StartsWith("MAC")),
            };

            // Generate fingerprint for each subset
            for (int i = 0; i < subsets.Length; i++)
            {
                var subset = subsets[i].ToList();
                if (subset.Any())
                {
                    var fingerprintData = string.Join("|", subset);
                    using var sha256 = SHA256.Create();
                    var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(fingerprintData));
                    fingerprints[$"Set{i + 1}"] = Convert.ToBase64String(hash);
                }
            }

            // Generate primary fingerprint from all components
            var allData = string.Join("|", components);
            using (var sha256 = SHA256.Create())
            {
                var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(allData));
                fingerprints["Primary"] = Convert.ToBase64String(hash);
            }

            return fingerprints;
        }

        private List<string> GetCurrentComponents()
        {
            var components = new List<string>();

            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                CollectWindowsHardwareInfo(components);
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                CollectLinuxHardwareInfo(components);
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                CollectMacHardwareInfo(components);
            }
            else
            {
                CollectGenericHardwareInfo(components);
            }

            components.Add($"Machine:{Environment.MachineName}");
            components.Add($"OSVer:{Environment.OSVersion}");
            components.Add($"Proc:{Environment.ProcessorCount}");

            components.Sort();
            return components;
        }

        private static string GetHashString(string input)
        {
            using var sha256 = SHA256.Create();
            var hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(input));
            return BitConverter.ToString(hash).Replace("-", "").ToLower();
        }
    }
}
    
