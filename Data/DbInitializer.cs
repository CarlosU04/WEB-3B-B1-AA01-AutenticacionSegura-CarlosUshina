using AutenticacionSeguraApp.Models;
using Microsoft.AspNetCore.Identity;

namespace AutenticacionSeguraApp.Data
{
    public static class DbInitializer
    {
        public static async Task SeedRolesAndAdminAsync(IServiceProvider serviceProvider)
        {
            var roleManager = serviceProvider.GetRequiredService<RoleManager<IdentityRole>>();
            var userManager = serviceProvider.GetRequiredService<UserManager<ApplicationUser>>();

            string[] roleNames = { "Administrador", "Cliente" };
            foreach (var roleName in roleNames)
            {
                if (!await roleManager.RoleExistsAsync(roleName))
                {
                    await roleManager.CreateAsync(new IdentityRole(roleName));
                }
            }

            // Administrador inicial controlado
            string adminEmail = "admin@tallerauto.com";
            var defaultAdmin = await userManager.FindByEmailAsync(adminEmail);
            if (defaultAdmin == null)
            {
                var adminUser = new ApplicationUser
                {
                    UserName = adminEmail,
                    Email = adminEmail,
                    NombreCompleto = "Administrador Principal",
                    EstaActivo = true,
                    EmailConfirmed = true,
                    FechaRegistro = DateTime.UtcNow
                };

                // Contraseña robusta para cumplimiento de directivas
                var result = await userManager.CreateAsync(adminUser, "Admin@2026Auto!");
                if (result.Succeeded)
                {
                    await userManager.AddToRoleAsync(adminUser, "Administrador");
                }
            }

            // Usuario Cliente de prueba inicial
            string clientEmail = "cliente@correo.com";
            var defaultClient = await userManager.FindByEmailAsync(clientEmail);
            if (defaultClient == null)
            {
                var clientUser = new ApplicationUser
                {
                    UserName = clientEmail,
                    Email = clientEmail,
                    NombreCompleto = "Carlos Ushiña (Cliente)",
                    EstaActivo = true,
                    EmailConfirmed = true,
                    FechaRegistro = DateTime.UtcNow
                };

                var result = await userManager.CreateAsync(clientUser, "Cliente@2026Auto!");
                if (result.Succeeded)
                {
                    await userManager.AddToRoleAsync(clientUser, "Cliente");
                }
            }
        }
    }
}
