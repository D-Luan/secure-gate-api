using System.ComponentModel.DataAnnotations;

namespace SecureGate.API.Models;

public class User
{
    [Key]
    public int Id { get; set; }
    public string GitHubId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Role { get; set; } = "Standard";
}
