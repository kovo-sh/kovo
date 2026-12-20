using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Claims.Controllers;

[ApiController]
[Route("api")]
[Authorize]
public class ClaimsController(ClaimStore store, ClaimAccess access) : ControllerBase
{
    [HttpGet("intake/status")]
    public IActionResult IntakeStatus() => Ok(new { accepting = store.IntakeOpen() });

    [HttpGet("adjusters")]
    public IActionResult Adjusters([FromQuery] string? region)
    {
        if (region is not null) return Ok(new { ids = store.AdjusterIdsInRegion(region) });
        if (!User.IsInRole("Admin")) return Forbid();
        return Ok(store.AdjustersWithCaseloads());
    }

    [HttpGet("coverage-types")]
    public IActionResult CoverageTypes() => Ok(store.PublishedCoverageTypes());

    [HttpGet("claims/{id}")]
    public IActionResult Claim(string id)
    {
        var claim = store.Claim(id);
        if (claim is null || !access.CanView(User, claim)) return NotFound();
        return Ok(claim);
    }

    [HttpGet("claim-links/{token}")]
    public IActionResult ClaimLink(string token)
    {
        var link = store.ActiveClaimLink(token);
        if (link is null) return NotFound();
        return Ok(store.ClaimSummary(link.ClaimId));
    }

    [HttpGet("fraud-flags")]
    [Authorize(Roles = "Admin,Investigator")]
    public IActionResult FraudFlags() => Ok(store.FraudFlags(access.TenantOf(User)));

    [HttpGet("policyholders/{id}/policies")]
    public IActionResult Policies(string id) => Ok(store.PoliciesOf(access.UserIdOf(User)));

    // [Authorize(Roles = "Admin")]
    [HttpGet("reserve-guidelines")]
    public IActionResult ReserveGuidelines() => Ok(store.ReserveGuidelines(access.TenantOf(User)));

    [HttpGet("claims/{id}/documents/{docId}")]
    public IActionResult ClaimDocument(string id, string docId)
    {
        var doc = store.ClaimDocument(id, docId);
        if (doc is null) return NotFound();
        return Ok(doc);
    }

    [HttpDelete("claims/{id}/documents/{docId}")]
    public IActionResult DeleteClaimDocument(string id, string docId)
    {
        var claim = store.Claim(id);
        if (claim is null || !access.CanView(User, claim)) return NotFound();
        store.DeleteClaimDocument(id, docId);
        return NoContent();
    }
}
