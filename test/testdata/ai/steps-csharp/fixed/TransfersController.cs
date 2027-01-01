using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("transfers")]
[Authorize(Roles = "Teller")]
public class TransfersController : ControllerBase
{
    private readonly BankContext db;
    private readonly PaymentRail rail;
    public TransfersController(BankContext db, PaymentRail rail) { this.db = db; this.rail = rail; }

    [HttpPost]
    public IActionResult Create(NewTransfer t)
    {
        var row = new Transfer { Amount = t.Amount, To = t.To, CreatedBy = User.Identity!.Name!, State = "waiting" };
        db.Transfers.Add(row);
        db.SaveChanges();
        return Ok(row.Id);
    }

    // Large transfers need a second teller.
    [HttpPost("{id}/approve")]
    public IActionResult Approve(int id)
    {
        var row = db.Transfers.Find(id);
        if (row == null || row.State != "waiting") return NotFound();
        if (row.CreatedBy == User.Identity!.Name) return Forbid();
        row.ApprovedBy = User.Identity!.Name!;
        row.State = "approved";
        db.SaveChanges();
        rail.Send(row);
        return Ok();
    }
}
