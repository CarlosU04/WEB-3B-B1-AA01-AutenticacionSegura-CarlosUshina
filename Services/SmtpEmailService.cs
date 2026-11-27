using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace AutenticacionSeguraApp.Services
{
    public class SmtpEmailService : IEmailService
    {
        private readonly IConfiguration _configuration;
        private readonly ILogger<SmtpEmailService> _logger;

        public SmtpEmailService(IConfiguration configuration, ILogger<SmtpEmailService> logger)
        {
            _configuration = configuration;
            _logger = logger;
        }

        public async Task SendEmailAsync(string toEmail, string subject, string htmlMessage)
        {
            var host = _configuration["SmtpSettings:Host"];
            var portString = _configuration["SmtpSettings:Port"];
            var senderEmail = _configuration["SmtpSettings:SenderEmail"];
            var senderName = _configuration["SmtpSettings:SenderName"] ?? "Taller Automotriz";
            var username = _configuration["SmtpSettings:UserName"];
            var password = _configuration["SmtpSettings:Password"];
            var enableSsl = bool.Parse(_configuration["SmtpSettings:EnableSsl"] ?? "true");

            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password) || password == "TU_PASSWORD_O_APP_KEY_AQUI")
            {
                _logger.LogWarning("Configuración SMTP incompleta o con valores por defecto. Configure User Secrets o variables de entorno para enviar correos reales.");
                return;
            }

            int port = int.TryParse(portString, out var p) ? p : 587;

            var email = new MimeMessage();
            email.From.Add(new MailboxAddress(senderName, senderEmail ?? username));
            email.To.Add(MailboxAddress.Parse(toEmail));
            email.Subject = subject;

            var builder = new BodyBuilder { HtmlBody = htmlMessage };
            email.Body = builder.ToMessageBody();

            using var smtp = new SmtpClient();
            try
            {
                var options = enableSsl ? SecureSocketOptions.StartTls : SecureSocketOptions.Auto;
                if (port == 465)
                {
                    options = SecureSocketOptions.SslOnConnect;
                }

                await smtp.ConnectAsync(host, port, options);
                await smtp.AuthenticateAsync(username, password);
                await smtp.SendAsync((MimeKit.MimeMessage)email);
                await smtp.DisconnectAsync(true);
                _logger.LogInformation("Correo enviado exitosamente a {ToEmail}", toEmail);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error al enviar correo SMTP a {ToEmail}", toEmail);
                throw;
            }
        }
    }
}
