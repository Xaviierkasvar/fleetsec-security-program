import xml.etree.ElementTree as ET
from xml.dom import minidom
from xml.etree.ElementTree import ParseError

from defusedxml.ElementTree import fromstring
from lxml import etree


def positivos(cuerpo):
    # ruleid: xml-inseguro
    etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)
    # ruleid: xml-inseguro
    etree.XMLParser()
    # ruleid: xml-inseguro
    etree.fromstring(cuerpo)
    # ruleid: xml-inseguro
    ET.fromstring(cuerpo)
    # ruleid: xml-inseguro
    minidom.parseString(cuerpo)


def negativos(cuerpo):
    # ok: xml-inseguro
    analizador = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
    # ok: xml-inseguro
    etree.fromstring(cuerpo, analizador)
    try:
        # ok: xml-inseguro
        return fromstring(cuerpo, forbid_dtd=True)
    except ParseError:
        return None
