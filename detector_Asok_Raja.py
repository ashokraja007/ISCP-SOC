import csv, json, re, sys

standalone_PII = {
    "phone": re.compile(r'\b\d{10}\b'),
    "aadhar": re.compile(r'\b\d{12}\b'),
    "passport": re.compile(r'^[A-Z]\d{7}$'), 
    "upi_id": re.compile(r'[\w.-]+@[\w.-]+')
}

COMBINATORIAL_CATEGORIES = {
    'NAME': ['name', 'first_name', 'last_name'],
    'EMAIL': ['email'],
    'ADDRESS': ['address', 'city', 'pin_code'],
    'DEVICE': ['device_id', 'ip_address']
}

def mask_value(key, value):

    s_val = str(value)
    if not s_val:
        return ""

    if key == 'phone':
        return f"{s_val[:2]}XXXXXX{s_val[-2:]}"
    if key == 'aadhar':
        return f"XXXXXXXX{s_val[-4:]}"
    if key == 'email':
        parts = s_val.split('@')
        if len(parts) == 2:
            local, domain = parts
            return f"{local[0]}...{local[-1]}@{domain}"
        else:
            return "[REDACTED_PII]"
    if 'name' in key:
        return s_val[0] + 'X' * (len(s_val) - 2) + s_val[-1] if len(s_val) > 1 else 'X'
    
    # Default for others like address, passport, IP, device_id, etc.
    return "[REDACTED_PII]"

def process_record(data): #Processes a single JSON record to find and redact PII.
    
    pii_keys_found = set()
    
    # 1. Check for Standalone PII
    for key, value in data.items():
        if key in standalone_PII and value:
            # Use search for phone/aadhar in case they are embedded, otherwise fullmatch
            if key in ('phone', 'aadhar'):
                if standalone_PII[key].search(str(value)):
                    pii_keys_found.add(key)
            else:
                 if standalone_PII[key].fullmatch(str(value)):
                    pii_keys_found.add(key)

    # 2. Check for Combinatorial PII
    categories_found = set()
    combinatorial_keys_in_record = []
    
    for category, keys in COMBINATORIAL_CATEGORIES.items():
        # Check if any key from this category is present and has a value in the data
        if any(k in data and data[k] for k in keys):
            categories_found.add(category)
            for k in keys:
                if k in data and data[k]:
                    combinatorial_keys_in_record.append(k)
    
    # If 2 or more distinct categories are found, mark their keys as PII
    if len(categories_found) >= 2:
        for key in combinatorial_keys_in_record:
            pii_keys_found.add(key)
            
    # 3. Determine final status and redact ONLY the identified PII keys
    is_pii = bool(pii_keys_found)
    redacted_data = data.copy()
    
    if is_pii:
        for key in pii_keys_found:
            if key in redacted_data and redacted_data[key] is not None:
                redacted_data[key] = mask_value(key, redacted_data[key])
                
    return is_pii, json.dumps(redacted_data)

def main(): #Main function to read, process, and write the CSV data.

    if len(sys.argv) < 2:
        print("Usage: python3 detector_Asok_Raja.py <input_csv_file>")
        sys.exit(1)
        
    input_filename = sys.argv[1]
    output_filename = 'redacted_output_Asok_Raja.csv'

    try:
        with open(input_filename, mode='r', encoding='utf-8') as infile, \
             open(output_filename, mode='w', encoding='utf-8', newline='') as outfile:
            
            reader = csv.DictReader(infile)
            writer = csv.writer(outfile)
            
            writer.writerow(['record_id', 'redacted_data_json', 'is_pii'])
            
            for row in reader:
                try:
                    record_id = row['record_id']
                    data_json = json.loads(row['data_json'])
                    
                    is_pii, redacted_json_str = process_record(data_json)
                    
                    writer.writerow([record_id, redacted_json_str, is_pii])
                    
                except json.JSONDecodeError:
                    print(f"Warning: Skipping invalid JSON in record_id: {row.get('record_id', 'N/A')}")
                except Exception as e:
                    print(f"An error occurred processing record_id {row.get('record_id', 'N/A')}: {e}")

        print(f"Processing complete. Output saved to {output_filename}")

    except FileNotFoundError:
        print(f"Error: Input file not found at {input_filename}")
        sys.exit(1)

if __name__ == "__main__":
    main()