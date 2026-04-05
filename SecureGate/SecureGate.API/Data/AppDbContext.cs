using Microsoft.EntityFrameworkCore;
using SecureGate.API.Models;

namespace SecureGate.API.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<User> Users { get; set; }
}
