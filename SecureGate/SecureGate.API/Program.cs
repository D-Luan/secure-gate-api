using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SecureGate.API.Data;
using SecureGate.API.Models;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultSignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
})
.AddCookie()
.AddJwtBearer(options =>
{
    var key = builder.Configuration["Jwt:Key"] ?? throw new InvalidOperationException("Missing JWT Key");

    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = builder.Configuration["Jwt:Issuer"],
        ValidAudience = builder.Configuration["Jwt:Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(key))
    };
})
.AddOAuth("GitHub", options =>
{
    options.ClientId = builder.Configuration["GitHub:ClientId"] ?? "";
    options.ClientSecret = builder.Configuration["GitHub:ClientSecret"] ?? "";
    options.CallbackPath = new PathString("/signin-github");
    options.AuthorizationEndpoint = "https://github.com/login/oauth/authorize";
    options.TokenEndpoint = "https://github.com/login/oauth/access_token";
    options.UserInformationEndpoint = "https://api.github.com/user";

    options.ClaimActions.MapJsonKey(ClaimTypes.NameIdentifier, "id");
    options.ClaimActions.MapJsonKey(ClaimTypes.Name, "login");

    options.Events.OnCreatingTicket = async context =>
    {
        var request = new HttpRequestMessage(HttpMethod.Get, context.Options.UserInformationEndpoint);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);

        var response = await context.Backchannel.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, context.HttpContext.RequestAborted);
        response.EnsureSuccessStatusCode();

        var user = await response.Content.ReadFromJsonAsync<JsonElement>();
        context.RunClaimActions(user);
    };
});

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("OnlyAdmin", policy => policy.RequireClaim(ClaimTypes.Role, "Admin"));
});

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", () => "Secure API up and running! Access it here: https://localhost:5001/login");

app.MapGet("/login", () => Results.Challenge(
    new AuthenticationProperties { RedirectUri = "/callback" },
    authenticationSchemes: new[] { "GitHub" }));

app.MapGet("/callback", async (HttpContext context, AppDbContext db, IConfiguration config) =>
{
    var authenticateResult = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    if (!authenticateResult.Succeeded) return Results.Unauthorized();

    var githubId = authenticateResult.Principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
    var githubName = authenticateResult.Principal.FindFirst(ClaimTypes.Name)?.Value;

    if (githubId is null) return Results.BadRequest("Fail to obtain GitHub ID");

    var user = await db.Users.FirstOrDefaultAsync(u => u.GitHubId == githubId);
    if (user is null)
    {
        user = new User { GitHubId = githubId, Name = githubName ?? "No Name", Role = "Standard" };
        db.Users.Add(user);
        await db.SaveChangesAsync();
    }

    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    var claims = new[]
    {
    new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
    new Claim(ClaimTypes.Name, user.Name),
    new Claim(ClaimTypes.Role, user.Role)
};

    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config["Jwt:Key"]!));
    var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

    var token = new JwtSecurityToken(
        issuer: config["Jwt:Issuer"],
        audience: config["Jwt:Audience"],
        claims: claims,
        expires: DateTime.UtcNow.AddHours(2),
        signingCredentials: creds
    );

    var jwtToken = new JwtSecurityTokenHandler().WriteToken(token);

    return Results.Ok(new { Token = jwtToken, Message = "Copy this token and send it in the header of subsequent requests -> Authorization: Bearer <token>" });
});

app.MapGet("/profile", (ClaimsPrincipal user) =>
{
    var name = user.FindFirst(ClaimTypes.Name)?.Value;
    var role = user.FindFirst(ClaimTypes.Role)?.Value;

    return Results.Ok($"Hello {name}! You are authenticated. Your current permission is: {role}");
}).RequireAuthorization();

app.MapGet("/admin", () =>
{
    return Results.Ok("Authorization granted! Welcome to the Administrators' secret area.");
}).RequireAuthorization("OnlyAdmin");

app.UseHttpsRedirection();

app.Run();