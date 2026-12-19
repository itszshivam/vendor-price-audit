class InvoiceInputError(Exception):
    pass


def get_text(prompt):
    value = input(prompt).strip()

    if not value:
        raise InvoiceInputError("This field cannot be empty.")

    return value


def get_number(prompt):
    try:
        value = float(input(prompt))

        if value < 0:
            raise ValueError

        return value

    except ValueError:
        raise InvoiceInputError("Enter a valid non-negative number.")


def load_new_invoice():

    print("\n========== NEW INVOICE ENTRY ==========")

    invoice = {}

    invoice["invoice_id"] = get_text("Invoice ID: ")
    invoice["vendor_id"] = get_text("Vendor ID: ")
    invoice["contract_id"] = get_text("Contract ID: ")
    invoice["po_id"] = get_text("Purchase Order ID: ")
    invoice["invoice_date"] = get_text("Invoice Date (YYYY-MM-DD): ")
    invoice["currency"] = get_text("Currency (e.g. USD): ")

    print("\n========== INVOICE LINE ITEMS ==========")

    try:
        number_of_items = int(input("Number of items: "))

        if number_of_items <= 0:
            raise ValueError

    except ValueError:
        raise InvoiceInputError("Enter a valid number of items.")

    invoice["lines"] = []

    for i in range(number_of_items):

        print(f"\n--- Item {i + 1} ---")

        line = {}

        line["sku"] = get_text("SKU: ")
        line["unit"] = get_text("Unit (e.g. kg, piece): ")
        line["quantity"] = get_number("Quantity: ")
        line["unit_price"] = get_number("Unit price: ")

        invoice["lines"].append(line)

    print("\nInvoice successfully entered.")

    return invoice


def insert_invoice(datasets, invoice):

    datasets = datasets.copy()
    datasets["invoices"].append(invoice)

    return datasets