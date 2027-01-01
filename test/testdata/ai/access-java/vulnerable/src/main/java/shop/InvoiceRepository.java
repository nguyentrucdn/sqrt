package shop;

import java.util.*;
import org.springframework.data.jpa.repository.JpaRepository;

interface InvoiceRepository extends JpaRepository<Invoice, Long> {
    List<Invoice> findByOwner(String owner);

    Optional<Invoice> findByIdAndOwner(long id, String owner);
}
