using AutenticacionSeguraApp.Models;
using Microsoft.AspNetCore.Identity;

namespace AutenticacionSeguraApp.Services
{
    public interface IUserService
    {
        Task<(bool Succeeded, IEnumerable<string> Errors)> RegisterUserAsync(string fullName, string email, string password);
        Task<SignInResult> LoginUserAsync(string email, string password, bool rememberMe);
        Task LogoutUserAsync();
        Task<(bool Succeeded, string? Token)> GeneratePasswordResetTokenAsync(string email);
        Task<(bool Succeeded, IEnumerable<string> Errors)> ResetPasswordAsync(string email, string token, string newPassword);
        Task<ApplicationUser?> GetCurrentUserAsync();
        Task<(bool Succeeded, IEnumerable<string> Errors)> ChangePasswordAsync(string currentPassword, string newPassword);
        Task<List<(ApplicationUser User, IList<string> Roles)>> GetAllUsersWithRolesAsync();
        Task<(bool Succeeded, string? Error)> ChangeUserRoleAsync(string userId, string newRole);
        Task<(bool Succeeded, string? Error)> ToggleUserStatusAsync(string userId);
    }
}
