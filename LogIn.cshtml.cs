using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using System.ComponentModel.DataAnnotations;
using System.Data;
using System.Collections.Generic;
using Microsoft.AspNetCore.Http;

namespace Generate2.Pages.Account
{
    public class LoginModel : PageModel
    {
        private readonly string _connectionString;
        private readonly ILogger<LoginModel> _logger;

        private static Assembly? _encryptionAssembly;
        private static Type? _verifierType;
        private static MethodInfo? _verifierMethod;

        public LoginModel(IConfiguration configuration, ILogger<LoginModel> logger)
        {
            _connectionString = configuration.GetConnectionString("PPUSRMNGR") ?? string.Empty;
            _logger = logger;
        }

        [BindProperty]
        public InputModel Input { get; set; } = new();

        public bool IsAccountLocked { get; set; } = false;

        public class InputModel
        {
            [Required(ErrorMessage = "Fields should not be blank")]
            public string Username { get; set; } = string.Empty;

            [Required(ErrorMessage = "Fields should not be blank")]
            public string Password { get; set; } = string.Empty;
        }

        public void OnGet() { }

        public async Task<IActionResult> OnPostAsync()
        {
            try
            {
                if (!ModelState.IsValid) return Page();

                string username = Input.Username.Trim();

                // 1. Check Session for existing attempts
                int currentSessionAttempts = HttpContext.Session.GetInt32("LoginAttempts") ?? 0;

                // 2. Immediate Lock Check
                if (currentSessionAttempts >= 3)
                {
                    IsAccountLocked = true;
                    return Page();
                }

                // 3. Database Lookup
                const string sqlSelect = "SELECT [USERPASS], [LOGATMP] FROM dbo.PPUSERENTRY WHERE [USERID]=@user";
                string? storedHash = null;
                int dbAtmp = 0;
                bool userExists = false;

                using (var conn = new SqlConnection(_connectionString))
                {
                    using var cmd = new SqlCommand(sqlSelect, conn);
                    cmd.Parameters.AddWithValue("@user", username);
                    await conn.OpenAsync();
                    using var reader = await cmd.ExecuteReaderAsync();

                    if (reader.Read())
                    {
                        userExists = true;
                        storedHash = reader["USERPASS"].ToString()?.Trim();
                        dbAtmp = reader["LOGATMP"] != DBNull.Value ? Convert.ToInt32(reader["LOGATMP"]) : 0;
                    }
                }

                // Use the higher count between Session and DB
                int totalAttempts = Math.Max(dbAtmp, currentSessionAttempts);

                // 4. Verification
                bool verified = userExists && !string.IsNullOrEmpty(storedHash) && await VerifyWithPhilplanLibraryAsync(storedHash, Input.Password);

                if (verified)
                {
                    // Success: Reset everything
                    HttpContext.Session.Remove("LoginAttempts");
                    await UpdateLoginAttempts(username, true, 0);
                    return RedirectToPage("/Home/Index");
                }
                else
                {
                    // Failure: Increment counters
                    int nextValue = totalAttempts + 1;
                    HttpContext.Session.SetInt32("LoginAttempts", nextValue);

                    if (userExists)
                    {
                        await UpdateLoginAttempts(username, false, nextValue);
                    }

                    if (nextValue >= 3)
                    {
                        IsAccountLocked = true;
                    }
                    else
                    {
                        // WE TARGET "Input.Password" specifically so the error 
                        // shows ONLY at the bottom of the password field.
                        ModelState.AddModelError("Input.Password", "Invalid username or password.");
                    }
                    return Page();
                }
            }
            catch (Exception ex)
            {
                _logger.LogCritical(ex, "Login processing failed.");
                ModelState.AddModelError("Input.Password", "Invalid username or password.");
                return Page();
            }
        }

        private async Task UpdateLoginAttempts(string username, bool isReset, int newValue)
        {
            try
            {
                using var conn = new SqlConnection(_connectionString);
                string sql = isReset
                    ? "UPDATE dbo.PPUSERENTRY SET LOGATMP = 0 WHERE [USERID] = @user"
                    : "UPDATE dbo.PPUSERENTRY SET LOGATMP = @val WHERE [USERID] = @user";

                using var cmd = new SqlCommand(sql, conn);
                cmd.Parameters.AddWithValue("@user", username.Trim());
                if (!isReset) cmd.Parameters.AddWithValue("@val", newValue);

                await conn.OpenAsync();
                await cmd.ExecuteNonQueryAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to update DB attempts for {User}", username);
            }
        }

        private async Task<bool> VerifyWithPhilplanLibraryAsync(string storedHash, string plainPassword)
        {
            var dllPath = Path.Combine(AppContext.BaseDirectory, "lib", "PhilplanLibraryEncryption.dll");
            if (!System.IO.File.Exists(dllPath)) return false;
            try
            {
                if (_encryptionAssembly == null) _encryptionAssembly = Assembly.LoadFrom(dllPath);
                if (_verifierMethod == null)
                {
                    var type = _encryptionAssembly.GetTypes().FirstOrDefault(t => !t.IsInterface);
                    _verifierMethod = type?.GetMethods().FirstOrDefault(m => m.Name.Contains("Decrypt") || m.Name.Contains("Verify"));
                    _verifierType = type;
                }
                if (_verifierMethod == null) return false;

                object? targetInstance = _verifierMethod.IsStatic ? null : Activator.CreateInstance(_verifierType!);
                object? result = _verifierMethod.GetParameters().Length == 1
                    ? _verifierMethod.Invoke(targetInstance, new object[] { storedHash })
                    : _verifierMethod.Invoke(targetInstance, new object[] { storedHash, plainPassword });

                return result switch { bool b => b, string s => string.Equals(s.Trim(), plainPassword.Trim()), _ => false };
            }
            catch { return false; }
        }
    }
}