using System.Security.Claims;

namespace Claims.Authorization;

public class ClaimAccess
{
    public string TenantOf(ClaimsPrincipal user) => user.FindFirstValue("tenant")!;

    public string UserIdOf(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public bool CanView(ClaimsPrincipal user, InsuranceClaim claim)
    {
        if (claim.TenantId == TenantOf(user)) return true;
        return claim.SharedWith.Contains(UserIdOf(user));
    }
}
