namespace LicenseManager
{
    /// <summary>
    /// Represents the result of a software activation attempt
    /// </summary>
    public class ActivationResult
    {
        /// <summary>
        /// Whether the activation was successful
        /// </summary>
        public bool Success { get; set; }

        /// <summary>
        /// The activation key if successful
        /// </summary>
        public string? Key { get; set; }

        /// <summary>
        /// Whether this is a temporary activation
        /// </summary>
        public bool IsTemporary { get; set; }

        /// <summary>
        /// Error message if activation failed
        /// </summary>
        public string? ErrorMessage { get; set; }

        /// <summary>
        /// Creates a successful activation result
        /// </summary>
        /// <param name="key">The activation key</param>
        /// <param name="isTemporary">Whether this is a temporary activation</param>
        /// <returns>A successful activation result</returns>
        public static ActivationResult CreateSuccess(string key, bool isTemporary = false)
        {
            return new ActivationResult
            {
                Success = true,
                Key = key,
                IsTemporary = isTemporary
            };
        }

        /// <summary>
        /// Creates a failed activation result
        /// </summary>
        /// <param name="errorMessage">The error message</param>
        /// <returns>A failed activation result</returns>
        public static ActivationResult CreateFailure(string errorMessage)
        {
            return new ActivationResult
            {
                Success = false,
                ErrorMessage = errorMessage
            };
        }
    }
}
