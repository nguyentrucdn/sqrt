package shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/invoices")
@PreAuthorize("isAuthenticated()")
class InvoiceController {
    private final InvoiceRepository invoices;

    InvoiceController(InvoiceRepository invoices) {
        this.invoices = invoices;
    }

    @GetMapping
    java.util.List<Invoice> list(Authentication who) {
        return invoices.findByOwner(who.getName());
    }

    @GetMapping("/{id}")
    Invoice show(@PathVariable long id, Authentication who) {
        return invoices.findByIdAndOwner(id, who.getName()).orElseThrow();
    }
}
