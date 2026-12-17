import olefile
import os
import sys
import argparse
import magic
from docx import Document

def get_mime_type(file_path):
    try:
        mime = magic.from_file(file_path)
        return str(mime)
    except:
        return "Desconocido"

def extract_docx_metadata(file_path):
    metadata = {}
    try:
        doc = Document(file_path)
        core_props = doc.core_properties
        metadata['author'] = core_props.author
        metadata['created'] = str(core_props.created)
        metadata['modified'] = str(core_props.last_modified_by)
    except Exception as e:
        metadata['error'] = str(e)
    return metadata

def calculate_risk_score(metadata, email_sender):
    score = 0
    reasons = []
    
    if not email_sender or '@' not in email_sender:
        return 0, "Error formato email"
    
    domain_sender = email_sender.split('@')[1].lower()
    author = metadata.get('author', '').lower()
    comments = metadata.get('comments', '').lower()
    
    # Check Domain Mismatch
    if author and '@' in author:
        author_domain = author.split('@')[1].lower()
        if author_domain != domain_sender:
            score += 40
            reasons.append(f"Domain Mismatch: {author_domain}")
            
    # Check Auto-Generated Author
    if any(x in author for x in ['microsoft word', 'microsoft office', 'pdfcreator', 'acrobat', 'system']):
        score += 20
        reasons.append(f"Autor Sistema: {author}")
        
    # Check Urgency
    if any(x in comments for x in ['urgent', 'actuar', 'inmediato', 'ya', 'urgentemente', 'bloqueado']):
        score += 15
        reasons.append("Urgencia detectada")
        
    if not author and 'modified_by' in metadata:
        score += 10
        reasons.append("Autor vacio")
        
    return score, reasons

def analyze_file(file_path, email_sender):
    print('\n' + '='*60)
    print('   PHISHING METADATA v2.0')
    print('='*60)
    print(f'Archivo: {os.path.basename(file_path)}')
    print(f'Remitente: {email_sender}')
    print('='*60)
    
    file_type = get_mime_type(file_path)
    print(f'Tipo detectado: {file_type}')
    
    metadata = {}
    
    if file_path.endswith('.docx'):
        metadata = extract_docx_metadata(file_path)
    elif file_path.endswith(('.doc', '.xls', '.ppt')):
        if olefile.isOleFile(file_path):
            ole = olefile.OleFileIO(file_path)
            metadata['comments'] = ""
            if ole.exists('\\x05SummaryInformation'):
                si = ole.openstream('\\x05SummaryInformation')
                try:
                    data = si.read().decode('utf-16-le', errors='ignore')
                    metadata['comments'] = data
                except:
                    pass
            ole.close()
    elif file_path.endswith('.pdf'):
        import pypdf
        try:
            reader = pypdf.PdfReader(file_path)
            info = reader.metadata
            metadata['author'] = info.author
        except Exception as e:
            metadata['error'] = str(e)
            
    if metadata:
        print('\n[METADATOS]')
        if 'author' in metadata: print(f'  Autor: {metadata["author"]}')
        if 'modified' in metadata: print(f'  Modificado por: {metadata["modified"]}')
        if 'comments' in metadata: print(f'  Comentarios: {metadata["comments"]}')
    else:
        print('\n[NO HAY DATOS METADATA]')

    score, reasons = calculate_risk_score(metadata, email_sender)
    
    print('\n[RESULTADO]')
    print(f'PUNTUACION: {score}/100')
    
    if score == 0:
        print('Estado: NO SE PUDO ANALIZAR')
    elif score < 30:
        print('Estado: SEGURO')
    elif score < 70:
        print('Estado: SOSPECHOSO')
    else:
        print('Estado: PELIGROSO')
        
    print('\n' + '='*60 + '\n')

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Phishing Analyzer')
    parser.add_argument('--file', required=True, help='Ruta archivo')
    parser.add_argument('--email', required=True, help='Email remitente')
    args = parser.parse_args()
    
    analyze_file(args.file, args.email)
