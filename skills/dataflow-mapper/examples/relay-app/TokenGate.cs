// Third sample target: relay token gate. Deliberately vulnerable. Never build or run it.
using System;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

namespace Relay
{
    [ApiController]
    public class TokenGate : ControllerBase
    {
        private static readonly byte[] Key = Encoding.UTF8.GetBytes(
            Environment.GetEnvironmentVariable("RELAY_JWT_KEY") ?? throw new InvalidOperationException());

        [HttpPost("/admin/flush")]
        public IActionResult Flush([FromHeader(Name = "Authorization")] string auth)
        {
            var handler = new JwtSecurityTokenHandler();
            var token = handler.ReadJwtToken(auth.Replace("Bearer ", ""));
            var role = token.Claims.First(c => c.Type == "role").Value;
            if (role != "admin") return Forbid();
            return Ok("flushed");
        }

        [HttpPost("/admin/flush/safe")]
        public IActionResult FlushSafe([FromHeader(Name = "Authorization")] string auth)
        {
            var handler = new JwtSecurityTokenHandler();
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(Key),
                ValidAlgorithms = new[] { SecurityAlgorithms.HmacSha256 },
                ValidateIssuer = true,
                ValidIssuer = "relay",
                ValidateAudience = true,
                ValidAudience = "relay-admin",
                ValidateLifetime = true,
            };
            var principal = handler.ValidateToken(auth.Replace("Bearer ", ""), parameters, out _);
            if (!principal.IsInRole("admin")) return Forbid();
            return Ok("flushed");
        }
    }
}
