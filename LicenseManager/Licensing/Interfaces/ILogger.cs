using System;

namespace LicenseManager
{
    /// <summary>
    /// Interface for logging operations in the license management system
    /// </summary>
    public interface ILogger
    {
        /// <summary>
        /// Logs a debug message
        /// </summary>
        /// <param name="message">The message to log</param>
        void LogDebug(string message);

        /// <summary>
        /// Logs an informational message
        /// </summary>
        /// <param name="message">The message to log</param>
        void LogInfo(string message);

        /// <summary>
        /// Logs a warning message
        /// </summary>
        /// <param name="message">The message to log</param>
        void LogWarning(string message);

        /// <summary>
        /// Logs an error message
        /// </summary>
        /// <param name="message">The message to log</param>
        void LogError(string message);

        /// <summary>
        /// Logs an error message with exception details
        /// </summary>
        /// <param name="message">The message to log</param>
        /// <param name="ex">The exception that occurred</param>
        void LogError(string message, Exception ex);

        /// <summary>
        /// Gets whether debug logging is enabled
        /// </summary>
        bool IsDebugEnabled { get; }

        /// <summary>
        /// Gets whether info logging is enabled
        /// </summary>
        bool IsInfoEnabled { get; }

        /// <summary>
        /// Gets whether warning logging is enabled
        /// </summary>
        bool IsWarningEnabled { get; }

        /// <summary>
        /// Gets whether error logging is enabled
        /// </summary>
        bool IsErrorEnabled { get; }
    }
}
