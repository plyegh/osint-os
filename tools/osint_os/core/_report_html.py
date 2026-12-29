# ruff: noqa
# Made by osint_os.core.report_made. Do not edit.
MADE_FROM = '7fa6a06e4a984a95aed48e8d67c31df2b0c665edce83a3b4723dfce8cf2669af jinja2 3.1.6'
from jinja2.runtime import LoopContext, Macro, Markup, Namespace, TemplateNotFound, TemplateReference, TemplateRuntimeError, Undefined, escape, identity, internalcode, markup_join, missing, str_join
name = 'report.html.j2'

def root(context, missing=missing, environment=environment):
    resolve = context.resolve_or_missing
    undefined = environment.undefined
    concat = environment.concat
    cond_expr_undefined = Undefined
    if 0: yield None
    l_0_lang = resolve('lang')
    l_0_report = resolve('report')
    l_0_t = resolve('t')
    l_0_case = resolve('case')
    l_0_masked = resolve('masked')
    l_0_limits = resolve('limits')
    l_0_imported = resolve('imported')
    l_0_fill = resolve('fill')
    l_0_inputs = l_0_finding = l_0_findings_table = missing
    try:
        t_1 = environment.filters['details']
    except KeyError:
        @internalcode
        def t_1(*unused):
            raise TemplateRuntimeError("No filter named 'details' found.")
    try:
        t_2 = environment.filters['iso']
    except KeyError:
        @internalcode
        def t_2(*unused):
            raise TemplateRuntimeError("No filter named 'iso' found.")
    try:
        t_3 = environment.filters['join']
    except KeyError:
        @internalcode
        def t_3(*unused):
            raise TemplateRuntimeError("No filter named 'join' found.")
    try:
        t_4 = environment.filters['length']
    except KeyError:
        @internalcode
        def t_4(*unused):
            raise TemplateRuntimeError("No filter named 'length' found.")
    try:
        t_5 = environment.filters['map']
    except KeyError:
        @internalcode
        def t_5(*unused):
            raise TemplateRuntimeError("No filter named 'map' found.")
    try:
        t_6 = environment.filters['replace']
    except KeyError:
        @internalcode
        def t_6(*unused):
            raise TemplateRuntimeError("No filter named 'replace' found.")
    try:
        t_7 = environment.filters['short']
    except KeyError:
        @internalcode
        def t_7(*unused):
            raise TemplateRuntimeError("No filter named 'short' found.")
    try:
        t_8 = environment.filters['size']
    except KeyError:
        @internalcode
        def t_8(*unused):
            raise TemplateRuntimeError("No filter named 'size' found.")
    try:
        t_9 = environment.filters['thing']
    except KeyError:
        @internalcode
        def t_9(*unused):
            raise TemplateRuntimeError("No filter named 'thing' found.")
    try:
        t_10 = environment.filters['when']
    except KeyError:
        @internalcode
        def t_10(*unused):
            raise TemplateRuntimeError("No filter named 'when' found.")
    pass
    yield '<!DOCTYPE html>\n<html lang="'
    yield escape((undefined(name='lang') if l_0_lang is missing else l_0_lang))
    yield '">\n<head>\n<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\'">\n<meta name="referrer" content="no-referrer">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>'
    yield escape(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'title'))
    yield '</title>\n<style>\n:root{color-scheme:light}\nbody{font:16px/1.6 "Noto Sans","Noto Sans CJK KR","Noto Sans KR","Malgun Gothic","Apple SD Gothic Neo",system-ui,sans-serif;margin:0 auto;max-width:820px;padding:48px 24px 64px;color:#1b1f24;background:#fff;overflow-wrap:anywhere}\n:lang(ko){word-break:keep-all}\nheader{border-bottom:3px solid #1f3a5f;padding-bottom:20px;margin-bottom:28px}\n.kind{color:#1f3a5f;font-weight:600;margin:0 0 6px}\nh1{font-size:30px;line-height:1.25;margin:0 0 14px}\nh2{font-size:21px;line-height:1.3;margin:44px 0 12px;color:#1f3a5f}\nh3{font-size:17px;line-height:1.35;margin:26px 0 8px}\np{margin:0 0 12px}\n.by{display:flex;flex-wrap:wrap;gap:4px 28px;margin:0}\n.by div{display:flex;gap:8px}.by dt{color:#57606a}.by dd{margin:0;font-weight:600}\n.small{font-size:14px;color:#57606a}\n.hidden{border-left:4px solid #9a6700;background:#fff8e5;padding:10px 14px;margin:0 0 14px}\n.text{white-space:pre-wrap}\ntable{border-collapse:collapse;width:100%;margin:8px 0 18px;table-layout:fixed;font-size:14.5px;line-height:1.5}\nth,td{padding:8px 10px 8px 0;text-align:left;vertical-align:top;border-bottom:1px solid #d8dee4}\nthead th{color:#57606a;font-weight:600;font-size:13px;border-bottom:1.5px solid #1f3a5f}\ntbody th{font-weight:600}\ncode{font:12.5px/1.5 "Noto Sans Mono","Noto Sans Mono CJK KR",ui-monospace,Menlo,Consolas,monospace;word-break:break-all}\n.sha{display:block;font-size:11.5px;color:#57606a}\n.tag{font-size:13px;color:#57606a}\n.check .tag:first-child{color:#8a4600;font-weight:600}\n.yes td:first-child{border-left:4px solid #1a7f37;padding-left:12px}\n.no td:first-child{border-left:4px solid #d0d7de;padding-left:12px}\n.no .check td:first-child{border-left-color:#d4861f}\n.ok{color:#116329;font-weight:600}.bad{color:#a40e26;font-weight:600}\n.gone{color:#a40e26;font-size:13px}\n.note{border-left:4px solid #d0d7de;padding:2px 0 2px 14px;margin:0 0 18px}\n.note p{margin:0}\n.facts{margin:0;font-size:13px;line-height:1.45}.facts div{margin:0 0 2px}.facts dt{display:inline;color:#57606a}.facts dt::after{content:": "}.facts dd{display:inline;margin:0}\n.appendix{border-top:3px solid #1f3a5f;margin-top:56px}\n.appendix table{font-size:13px}\n@page{size:A4;margin:18mm 17mm 20mm;@bottom-right{content:counter(page) " / " counter(pages);font:9pt sans-serif;color:#57606a}}\n@media print{\nbody{margin:0;max-width:none;padding:0;font-size:10.5pt;line-height:1.55}\nh1{font-size:21pt}h2{font-size:14.5pt;margin-top:9mm}h3{font-size:11.5pt}\ntable{font-size:9.5pt}thead th{font-size:8.5pt}.small,.tag{font-size:9pt}\ncode,.appendix table,.facts{font-size:8pt}.sha{font-size:7.5pt}\nh2,h3{break-after:avoid}h2+p,h3+p{break-after:avoid}\nthead{display:table-header-group}tr,.note,.hidden{break-inside:avoid}\n.appendix{break-before:page;margin-top:0}\np,.text{orphans:3;widows:3}\n.hidden{-webkit-print-color-adjust:exact;print-color-adjust:exact}\n}\n</style>\n</head>\n<body>\n'
    def macro(l_1_items):
        t_11 = []
        l_1_max_inputs = resolve('max_inputs')
        if l_1_items is missing:
            l_1_items = undefined("parameter 'items' was not provided", name='items')
        pass
        t_11.append(
            escape(t_3(context.eval_ctx, l_1_items[:(undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)], ', ')),
        )
        if (t_4(l_1_items) > (undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)):
            pass
            t_11.extend((
                ' ',
                escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'more', n=(t_4(l_1_items) - (undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)))),
            ))
        return concat(t_11)
    context.exported_vars.add('inputs')
    context.vars['inputs'] = l_0_inputs = Macro(environment, macro, 'inputs', ('items',), False, False, False, context.eval_ctx.autoescape)
    def macro(l_1_f, l_1_open):
        t_12 = []
        l_1_cited = resolve('cited')
        if l_1_f is missing:
            l_1_f = undefined("parameter 'f' was not provided", name='f')
        if l_1_open is missing:
            l_1_open = undefined("parameter 'open' was not provided", name='open')
        pass
        t_12.append(
            '<tr',
        )
        if (l_1_open and (environment.getattr(l_1_f, 'severity') == 'check')):
            pass
            t_12.append(
                ' class="check"',
            )
        t_12.extend((
            '><td>',
            escape(environment.getattr(l_1_f, 'text')),
            '</td><td>',
        ))
        if l_1_open:
            pass
            t_12.extend((
                '<span class="tag">',
                escape((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'to_check') if (environment.getattr(l_1_f, 'severity') == 'check') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'info'))),
                '</span><br>',
            ))
        t_12.extend((
            '<span class="tag">',
            escape(environment.getattr(l_1_f, 'status_text')),
            '</span></td><td>',
            escape(context.call((undefined(name='cited') if l_1_cited is missing else l_1_cited), environment.getattr(l_1_f, 'evidence'))),
            '</td></tr>\n',
        ))
        return concat(t_12)
    context.exported_vars.add('finding')
    context.vars['finding'] = l_0_finding = Macro(environment, macro, 'finding', ('f', 'open'), False, False, False, context.eval_ctx.autoescape)
    def macro(l_1_rows, l_1_open):
        t_13 = []
        if l_1_rows is missing:
            l_1_rows = undefined("parameter 'rows' was not provided", name='rows')
        if l_1_open is missing:
            l_1_open = undefined("parameter 'open' was not provided", name='open')
        pass
        t_13.extend((
            '<table class="',
            escape(('no' if l_1_open else 'yes')),
            '">\n<thead><tr><th>',
            escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'finding')),
            '</th><th style="width:19%">',
            escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'status')),
            '</th><th style="width:15%">',
            escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'evidence')),
            '</th></tr></thead>\n<tbody>\n',
        ))
        for l_2_f in l_1_rows:
            _loop_vars = {}
            pass
            t_13.append(
                escape(context.call((undefined(name='finding') if l_0_finding is missing else l_0_finding), l_2_f, l_1_open, _loop_vars=_loop_vars)),
            )
        l_2_f = missing
        t_13.append(
            '</tbody></table>\n',
        )
        return concat(t_13)
    context.exported_vars.add('findings_table')
    context.vars['findings_table'] = l_0_findings_table = Macro(environment, macro, 'findings_table', ('rows', 'open'), False, False, False, context.eval_ctx.autoescape)
    yield '<header>\n'
    if (environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'title') != environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'report')):
        pass
        yield '<p class="kind">'
        yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'report'))
        yield '</p>'
    yield '\n<h1>'
    yield escape(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'title'))
    yield '</h1>\n<dl class="by">\n'
    if environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'author'):
        pass
        yield '<div><dt>'
        yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'author'))
        yield '</dt><dd>'
        yield escape(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'author'))
        yield '</dd></div>'
    yield '\n<div><dt>'
    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'date'))
    yield '</dt><dd>'
    yield escape(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'date'))
    yield '</dd></div>\n<div><dt>'
    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'case'))
    yield '</dt><dd>'
    yield escape(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'name'))
    yield '</dd></div>\n</dl>\n</header>\n'
    if environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'mask'):
        pass
        yield '<p class="hidden">'
        yield escape((undefined(name='masked') if l_0_masked is missing else l_0_masked))
        yield ' '
        yield escape((undefined(name='limits') if l_0_limits is missing else l_0_limits))
        yield '</p>\n'
    yield '<p class="small">'
    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'untrusted'))
    yield ' '
    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'zone'))
    yield '</p>\n'
    if (undefined(name='imported') if l_0_imported is missing else l_0_imported):
        pass
        yield '<p class="small"><strong>'
        yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'imported'))
        yield '.</strong> '
        yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'imported_note', date=t_2(environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'at'))))
        if environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'missing_evidence'):
            pass
            yield ' '
            yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'missing_evidence', n=environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'missing_evidence')))
        yield '</p>\n'
    l_1_loop = missing
    for l_1_part, l_1_loop in LoopContext(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'sections'), undefined):
        l_1_confirmed = resolve('confirmed')
        l_1_opened = resolve('opened')
        l_1_gaps = resolve('gaps')
        l_1_unchecked = resolve('unchecked')
        l_1_notes = resolve('notes')
        l_1_changes = resolve('changes')
        l_1_counts = resolve('counts')
        l_1_watched = resolve('watched')
        l_1_evidence = resolve('evidence')
        l_1_bad_files = resolve('bad_files')
        l_1_files = resolve('files')
        l_1_method = resolve('method')
        l_1_scope = resolve('scope')
        l_1_generated = resolve('generated')
        l_1_audit = resolve('audit')
        _loop_vars = {}
        pass
        yield '\n<section id="'
        yield escape(l_1_part)
        yield '">\n<h2>'
        yield escape(environment.getattr(l_1_loop, 'index'))
        yield '. '
        yield escape(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), l_1_part))
        yield '</h2>\n'
        if (l_1_part == 'summary'):
            pass
            if context.call(environment.getattr(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'summary'), 'strip'), _loop_vars=_loop_vars):
                pass
                yield '<div class="text">'
                yield escape(context.call(environment.getattr(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'summary'), 'strip'), _loop_vars=_loop_vars))
                yield '</div>'
            else:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_summary'))
                yield '</p>'
            yield '\n'
            if context.call(environment.getattr(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description'), 'strip'), _loop_vars=_loop_vars):
                pass
                yield '<h3>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'about_case'))
                yield '</h3>\n<div class="text">'
                yield escape(context.call(environment.getattr(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description'), 'strip'), _loop_vars=_loop_vars))
                yield '</div>\n'
        elif (l_1_part == 'findings'):
            pass
            if (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed):
                pass
                yield '<h3>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'confirmed_part'))
                yield '</h3>\n'
                yield escape(context.call((undefined(name='findings_table') if l_0_findings_table is missing else l_0_findings_table), (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed), False, _loop_vars=_loop_vars))
                yield '\n'
            elif (undefined(name='opened') if l_1_opened is missing else l_1_opened):
                pass
                yield '<p>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'none_confirmed'))
                yield '</p>\n'
            if (undefined(name='opened') if l_1_opened is missing else l_1_opened):
                pass
                yield '<h3>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'open_part'))
                yield '</h3>\n<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'open_note'))
                yield '</p>\n'
                yield escape(context.call((undefined(name='findings_table') if l_0_findings_table is missing else l_0_findings_table), (undefined(name='opened') if l_1_opened is missing else l_1_opened), True, _loop_vars=_loop_vars))
                yield '\n'
            if ((not (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed)) and (not (undefined(name='opened') if l_1_opened is missing else l_1_opened))):
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_findings'))
                yield '</p>\n'
        elif (l_1_part == 'unchecked'):
            pass
            if ((undefined(name='gaps') if l_1_gaps is missing else l_1_gaps) or (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked)):
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'unchecked_note'))
                yield '</p>\n'
                if (undefined(name='gaps') if l_1_gaps is missing else l_1_gaps):
                    pass
                    yield '<ul>\n'
                    for l_2_f in (undefined(name='gaps') if l_1_gaps is missing else l_1_gaps):
                        _loop_vars = {}
                        pass
                        yield '<li>'
                        yield escape(environment.getattr(l_2_f, 'text'))
                        if (environment.getattr(l_2_f, 'status') == 'rejected'):
                            pass
                            yield ' <span class="tag">('
                            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'rejected'))
                            yield ')</span>'
                        yield '</li>\n'
                    l_2_f = missing
                    yield '</ul>\n'
                if (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked):
                    pass
                    yield '<table>\n<thead><tr><th style="width:32%">'
                    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name'))
                    yield '</th><th style="width:32%">'
                    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'reason'))
                    yield '</th><th>'
                    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'inputs'))
                    yield '</th></tr></thead>\n<tbody>\n'
                    for l_2_u in (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked):
                        l_2_title = resolve('title')
                        l_2_why = resolve('why')
                        _loop_vars = {}
                        pass
                        yield '<tr><td>'
                        yield escape((context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_u, 'module'), _loop_vars=_loop_vars) if environment.getattr(l_2_u, 'module') else '–'))
                        yield '</td><td>'
                        yield escape(context.call((undefined(name='why') if l_2_why is missing else l_2_why), l_2_u, _loop_vars=_loop_vars))
                        if environment.getattr(l_2_u, 'message'):
                            pass
                            yield escape((': ' if context.call((undefined(name='why') if l_2_why is missing else l_2_why), l_2_u, _loop_vars=_loop_vars) else cond_expr_undefined("the inline if-expression on line 123 in 'report.html.j2' evaluated to false and no else section was defined.")))
                            yield escape(t_7(environment.getattr(l_2_u, 'message')))
                        if environment.getattr(l_2_u, 'left_out'):
                            pass
                            yield ' <span class="tag">('
                            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'rejected'))
                            yield ')</span>'
                        yield '</td><td>'
                        yield escape(context.call((undefined(name='inputs') if l_0_inputs is missing else l_0_inputs), environment.getattr(l_2_u, 'inputs'), _loop_vars=_loop_vars))
                        yield '</td></tr>\n'
                    l_2_u = l_2_title = l_2_why = missing
                    yield '</tbody></table>\n'
            else:
                pass
                yield '<p>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_unchecked'))
                yield '</p>\n'
        elif (l_1_part == 'notes'):
            pass
            t_14 = 1
            for l_2_n in (undefined(name='notes') if l_1_notes is missing else l_1_notes):
                l_2_zone = resolve('zone')
                _loop_vars = {}
                pass
                yield '<div class="note"><p class="small">'
                yield escape(t_10(environment.getattr(l_2_n, 'ts')))
                yield ' '
                yield escape((undefined(name='zone') if l_2_zone is missing else l_2_zone))
                yield ' · '
                yield escape(t_9(environment.getattr(l_2_n, 'entity_id')))
                if context.call(environment.getattr(environment.getattr(l_2_n, 'actor'), 'startswith'), 'imported:', _loop_vars=_loop_vars):
                    pass
                    yield ' · '
                    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'from_sender'))
                if environment.getattr(l_2_n, 'by_ai'):
                    pass
                    yield ' · '
                    yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'by_ai'))
                    if environment.getattr(l_2_n, 'said'):
                        pass
                        yield ': '
                        yield escape(environment.getattr(l_2_n, 'said'))
                yield '</p>\n<div class="text">'
                yield escape(environment.getattr(l_2_n, 'text'))
                yield '</div></div>\n'
                t_14 = 0
            l_2_n = l_2_zone = missing
            if t_14:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_notes'))
                yield '</p>\n'
        elif (l_1_part == 'changes'):
            pass
            if (undefined(name='changes') if l_1_changes is missing else l_1_changes):
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'changes_note'))
                if (environment.getattr((undefined(name='counts') if l_1_counts is missing else l_1_counts), 'changes') > t_4((undefined(name='changes') if l_1_changes is missing else l_1_changes))):
                    pass
                    yield ' '
                    yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'changes_cut', n=t_4((undefined(name='changes') if l_1_changes is missing else l_1_changes)), all=environment.getattr((undefined(name='counts') if l_1_counts is missing else l_1_counts), 'changes'), _loop_vars=_loop_vars))
                yield '</p>\n<table>\n<thead><tr><th style="width:18%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'time'))
                yield '</th><th style="width:27%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'about'))
                yield '</th><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'change'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_2_c in (undefined(name='changes') if l_1_changes is missing else l_1_changes):
                    l_2_role_text = resolve('role_text')
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '<tr><td>'
                    yield escape(t_10(environment.getattr(l_2_c, 'ts')))
                    yield '</td><td>'
                    yield escape(t_9(environment.getattr(l_2_c, 'entity_id')))
                    yield '</td><td>'
                    if (environment.getattr(l_2_c, 'kind') == 'changed'):
                        pass
                        yield escape((markup_join((t_9(environment.getattr(l_2_c, 'subject')), ' · ', )) if (environment.getattr(l_2_c, 'subject') != environment.getattr(l_2_c, 'entity_id')) else cond_expr_undefined("the inline if-expression on line 143 in 'report.html.j2' evaluated to false and no else section was defined.")))
                        yield escape(environment.getattr(l_2_c, 'attr'))
                        yield ': '
                        yield escape(t_7(environment.getattr(l_2_c, 'old')))
                        yield ' → '
                        yield escape(t_7(environment.getattr(l_2_c, 'new')))
                    else:
                        pass
                        yield escape(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), environment.getattr(l_2_c, 'kind')))
                        yield ': '
                        yield escape(t_9(environment.getattr(l_2_c, 'subject')))
                        if environment.getattr(l_2_c, 'role_detail'):
                            pass
                            yield ' ('
                            yield escape(context.call((undefined(name='role_text') if l_2_role_text is missing else l_2_role_text), environment.getattr(l_2_c, 'role_detail'), _loop_vars=_loop_vars))
                            yield ')'
                    yield '<br><span class="tag">'
                    yield escape(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_c, 'module'), _loop_vars=_loop_vars))
                    yield '</span></td></tr>\n'
                l_2_c = l_2_role_text = l_2_title = missing
                yield '</tbody></table>\n'
            else:
                pass
                yield '<p class="small">'
                yield escape((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_changes') if (undefined(name='watched') if l_1_watched is missing else l_1_watched) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'not_watched')))
                yield '</p>\n'
        elif (l_1_part == 'evidence'):
            pass
            if (undefined(name='evidence') if l_1_evidence is missing else l_1_evidence):
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'evidence_note'))
                yield '</p>\n'
                if (undefined(name='bad_files') if l_1_bad_files is missing else l_1_bad_files):
                    pass
                    yield '<p class="bad">'
                    yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'evidence_bad', n=(undefined(name='bad_files') if l_1_bad_files is missing else l_1_bad_files), _loop_vars=_loop_vars))
                    yield '</p>\n'
                yield '<table>\n<thead><tr><th style="width:9%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'number'))
                yield '</th><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'file'))
                yield '</th><th style="width:34%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'source'))
                yield '</th><th style="width:17%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'retrieved'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_2_ev in (undefined(name='evidence') if l_1_evidence is missing else l_1_evidence):
                    l_2_about = resolve('about')
                    l_2_max_items = resolve('max_items')
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '<tr><th>'
                    yield escape(environment.getattr(l_2_ev, 'number'))
                    yield '</th><td>'
                    yield escape((t_3(context.eval_ctx, t_5(context, context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars)[:(undefined(name='max_items') if l_2_max_items is missing else l_2_max_items)], 'thing'), ', ') or '–'))
                    if (t_4(context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars)) > (undefined(name='max_items') if l_2_max_items is missing else l_2_max_items)):
                        pass
                        yield ' '
                        yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'more', n=(t_4(context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars)) - (undefined(name='max_items') if l_2_max_items is missing else l_2_max_items)), _loop_vars=_loop_vars))
                    yield '<br><span class="tag">'
                    yield escape(environment.getattr(l_2_ev, 'content_type'))
                    yield ' · '
                    yield escape(t_8(environment.getattr(l_2_ev, 'size')))
                    yield '</span><code class="sha">SHA-256 '
                    yield escape(environment.getattr(l_2_ev, 'sha256'))
                    yield '</code>'
                    if (environment.getattr(l_2_ev, 'state') != 'ok'):
                        pass
                        yield '<span class="bad">'
                        yield escape(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), markup_join(('file_', environment.getattr(l_2_ev, 'state'), ))))
                        yield '</span>'
                    yield '</td><td>'
                    yield escape(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_ev, 'module'), _loop_vars=_loop_vars))
                    if environment.getattr(l_2_ev, 'url'):
                        pass
                        yield '<br><code>'
                        yield escape(t_7(environment.getattr(l_2_ev, 'url'), 500))
                        yield '</code>'
                    yield '</td><td>'
                    yield escape(t_10(environment.getattr(l_2_ev, 'retrieved_at')))
                    yield '</td></tr>\n'
                l_2_ev = l_2_about = l_2_max_items = l_2_title = missing
                yield '</tbody></table>\n'
            else:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_evidence'))
                yield '</p>\n'
            if (undefined(name='files') if l_1_files is missing else l_1_files):
                pass
                yield '<h3>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'files'))
                yield '</h3>\n<table>\n<thead><tr><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'file'))
                yield '</th><th style="width:14%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'size'))
                yield '</th><th style="width:17%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'first_seen'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_2_f in (undefined(name='files') if l_1_files is missing else l_1_files):
                    _loop_vars = {}
                    pass
                    yield '<tr><td>'
                    yield escape(environment.getattr(l_2_f, 'name'))
                    yield '<code class="sha">SHA-256 '
                    yield escape(environment.getattr(l_2_f, 'sha256'))
                    yield '</code></td><td>'
                    yield escape((t_8(environment.getattr(l_2_f, 'size')) if environment.getattr(l_2_f, 'size') else '–'))
                    yield '</td><td>'
                    yield escape(t_10(environment.getattr(l_2_f, 'first_seen')))
                    yield '</td></tr>\n'
                l_2_f = missing
                yield '</tbody></table>\n'
        elif (l_1_part == 'method'):
            pass
            yield '<table>\n<tbody>\n<tr><th style="width:30%">'
            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'runs'))
            yield '</th><td>'
            yield escape(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'runs'))
            yield '</td></tr>\n'
            if environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'first'):
                pass
                yield '<tr><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'period'))
                yield '</th><td>'
                yield escape(t_10(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'first')))
                yield ' – '
                yield escape(t_10(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'last')))
                yield '</td></tr>\n<tr><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'network'))
                yield '</th><td>'
                l_2_loop = missing
                for (l_2_k, l_2_n), l_2_loop in LoopContext(context.call(environment.getattr(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'network'), 'items'), _loop_vars=_loop_vars), undefined):
                    _loop_vars = {}
                    pass
                    yield escape((', ' if (not environment.getattr(l_2_loop, 'first')) else cond_expr_undefined("the inline if-expression on line 178 in 'report.html.j2' evaluated to false and no else section was defined.")))
                    yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), markup_join(('net_', l_2_k, )), n=l_2_n, _loop_vars=_loop_vars))
                l_2_loop = l_2_k = l_2_n = missing
                yield '</td></tr>'
            yield '\n<tr><th>'
            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'scope'))
            yield '</th><td>'
            yield escape((t_3(context.eval_ctx, (undefined(name='scope') if l_1_scope is missing else l_1_scope), ', ') if (undefined(name='scope') if l_1_scope is missing else l_1_scope) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_scope')))
            yield '</td></tr>\n<tr><th>'
            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm'))
            yield '</th><td>'
            yield escape((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm_yes') if environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'allow_external_llm') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm_no')))
            yield '</td></tr>\n<tr><th>'
            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'engine'))
            yield '</th><td>'
            yield escape(environment.getattr((undefined(name='generated') if l_1_generated is missing else l_1_generated), 'engine'))
            yield '</td></tr>\n<tr><th>'
            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'audit'))
            yield '</th><td class="'
            yield escape(('ok' if environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'ok') else 'bad'))
            yield '">'
            if environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'ok'):
                pass
                yield escape(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'audit_ok', n=environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'entries'), _loop_vars=_loop_vars))
            else:
                pass
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'audit_bad'))
                yield ': '
                yield escape(environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'message'))
            yield '</td></tr>\n</tbody></table>\n'
            if environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'modules'):
                pass
                yield '<table>\n<thead><tr><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name'))
                yield '</th><th style="width:44%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'level'))
                yield '</th><th style="width:12%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'times'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_2_m in environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'modules'):
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '<tr><td>'
                    yield escape(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_m, 'module'), _loop_vars=_loop_vars))
                    yield '<br><span class="tag">'
                    yield escape(environment.getattr(l_2_m, 'module'))
                    yield '</span></td><td>'
                    yield escape(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), markup_join(('level_', environment.getattr(l_2_m, 'level'), ))))
                    yield '</td><td>'
                    yield escape(environment.getattr(l_2_m, 'runs'))
                    yield '</td></tr>\n'
                l_2_m = l_2_title = missing
                yield '</tbody></table>\n'
            else:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_modules'))
                yield '</p>\n'
        yield '</section>\n'
    l_1_loop = l_1_part = l_1_confirmed = l_1_opened = l_1_gaps = l_1_unchecked = l_1_notes = l_1_changes = l_1_counts = l_1_watched = l_1_evidence = l_1_bad_files = l_1_files = l_1_method = l_1_scope = l_1_generated = l_1_audit = missing
    for l_1_part in environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'appendix'):
        l_1_entities_by_type = resolve('entities_by_type')
        l_1_relations = resolve('relations')
        l_1_sure_notes = resolve('sure_notes')
        l_1_timeline = resolve('timeline')
        _loop_vars = {}
        pass
        yield '\n<section class="appendix" id="'
        yield escape(l_1_part)
        yield '">\n<h2>'
        yield escape(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), l_1_part))
        yield '</h2>\n'
        if (l_1_part == 'values'):
            pass
            t_15 = 1
            for (l_2_type, l_2_items) in context.call(environment.getattr((undefined(name='entities_by_type') if l_1_entities_by_type is missing else l_1_entities_by_type), 'items'), _loop_vars=_loop_vars):
                l_2_type_name = resolve('type_name')
                _loop_vars = {}
                pass
                yield '<h3>'
                yield escape(context.call((undefined(name='type_name') if l_2_type_name is missing else l_2_type_name), l_2_type, _loop_vars=_loop_vars))
                yield ' ('
                yield escape(t_4(l_2_items))
                yield ')</h3>\n<table>\n<thead><tr><th style="width:27%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'value'))
                yield '</th><th style="width:18%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'sources'))
                yield '</th><th style="width:12%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'last_seen'))
                yield '</th><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'attributes'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_3_e in l_2_items:
                    l_3_gone = resolve('gone')
                    l_3_gone_text = resolve('gone_text')
                    l_3_facts = resolve('facts')
                    _loop_vars = {}
                    pass
                    yield '<tr><td>'
                    yield escape(environment.getattr(l_3_e, 'value'))
                    if (environment.getattr(l_3_e, 'id') in (undefined(name='gone') if l_3_gone is missing else l_3_gone)):
                        pass
                        yield '<br><span class="gone">'
                        yield escape(context.call((undefined(name='gone_text') if l_3_gone_text is missing else l_3_gone_text), environment.getattr(l_3_e, 'id'), _loop_vars=_loop_vars))
                        yield '</span>'
                    yield '</td><td>'
                    yield escape(t_3(context.eval_ctx, environment.getattr(l_3_e, 'sources'), ', '))
                    yield '<br><span class="tag">'
                    yield escape((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'analyst') if (environment.getattr(l_3_e, 'trust') == 'analyst') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'untrusted_by')))
                    yield '</span></td><td>'
                    yield escape(t_10(environment.getattr(l_3_e, 'last_seen')))
                    yield '</td><td><dl class="facts">'
                    for (l_4_k, l_4_v) in context.call((undefined(name='facts') if l_3_facts is missing else l_3_facts), environment.getattr(l_3_e, 'attrs'), _loop_vars=_loop_vars):
                        _loop_vars = {}
                        pass
                        if l_4_k:
                            pass
                            yield '<div><dt>'
                            yield escape(l_4_k)
                            yield '</dt><dd>'
                            yield escape(l_4_v)
                            yield '</dd></div>'
                        else:
                            pass
                            yield '<div class="tag">'
                            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'cut'))
                            yield '</div>'
                    l_4_k = l_4_v = missing
                    yield '</dl></td></tr>\n'
                l_3_e = l_3_gone = l_3_gone_text = l_3_facts = missing
                yield '</tbody></table>\n'
                t_15 = 0
            l_2_type = l_2_items = l_2_type_name = missing
            if t_15:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_entities'))
                yield '</p>\n'
            yield '<h3>'
            yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'relations'))
            yield '</h3>\n'
            if (undefined(name='relations') if l_1_relations is missing else l_1_relations):
                pass
                for l_2_note in (undefined(name='sure_notes') if l_1_sure_notes is missing else l_1_sure_notes):
                    _loop_vars = {}
                    pass
                    yield '<p class="small">'
                    yield escape(l_2_note)
                    yield '</p>\n'
                l_2_note = missing
                yield '<table>\n<thead><tr><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'from'))
                yield '</th><th style="width:19%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'kind'))
                yield '</th><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'to'))
                yield '</th><th style="width:19%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'source'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_2_r in (undefined(name='relations') if l_1_relations is missing else l_1_relations):
                    l_2_role_of = resolve('role_of')
                    l_2_role_text = resolve('role_text')
                    l_2_sure = resolve('sure')
                    l_2_gone = resolve('gone')
                    l_2_gone_text = resolve('gone_text')
                    _loop_vars = {}
                    pass
                    yield '<tr><td>'
                    yield escape(t_9(environment.getattr(l_2_r, 'src')))
                    yield '</td><td>'
                    yield escape(t_6(context.eval_ctx, environment.getattr(l_2_r, 'kind'), '_', ' '))
                    if context.call((undefined(name='role_of') if l_2_role_of is missing else l_2_role_of), environment.getattr(l_2_r, 'attrs'), _loop_vars=_loop_vars):
                        pass
                        yield ' ('
                        yield escape(context.call((undefined(name='role_text') if l_2_role_text is missing else l_2_role_text), context.call((undefined(name='role_of') if l_2_role_of is missing else l_2_role_of), environment.getattr(l_2_r, 'attrs'), _loop_vars=_loop_vars), _loop_vars=_loop_vars))
                        yield ')'
                    if context.call((undefined(name='sure') if l_2_sure is missing else l_2_sure), l_2_r, _loop_vars=_loop_vars):
                        pass
                        yield '<br><span class="tag">'
                        yield escape(context.call((undefined(name='sure') if l_2_sure is missing else l_2_sure), l_2_r, _loop_vars=_loop_vars))
                        yield '</span>'
                    yield '</td><td>'
                    yield escape(t_9(environment.getattr(l_2_r, 'dst')))
                    if (environment.getattr(l_2_r, 'id') in (undefined(name='gone') if l_2_gone is missing else l_2_gone)):
                        pass
                        yield '<br><span class="gone">'
                        yield escape(context.call((undefined(name='gone_text') if l_2_gone_text is missing else l_2_gone_text), environment.getattr(l_2_r, 'id'), _loop_vars=_loop_vars))
                        yield '</span>'
                    yield '</td><td>'
                    yield escape(environment.getattr(l_2_r, 'source'))
                    yield '</td></tr>\n'
                l_2_r = l_2_role_of = l_2_role_text = l_2_sure = l_2_gone = l_2_gone_text = missing
                yield '</tbody></table>\n'
            else:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_relations'))
                yield '</p>\n'
        else:
            pass
            if (undefined(name='timeline') if l_1_timeline is missing else l_1_timeline):
                pass
                yield '<table>\n<thead><tr><th style="width:17%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'time'))
                yield '</th><th style="width:18%">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'event'))
                yield '</th><th>'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'details'))
                yield '</th></tr></thead>\n<tbody>\n'
                for l_2_x in (undefined(name='timeline') if l_1_timeline is missing else l_1_timeline):
                    _loop_vars = {}
                    pass
                    yield '<tr><td>'
                    yield escape(t_10(environment.getattr(l_2_x, 'ts')))
                    yield '</td><td>'
                    yield escape(environment.getattr(l_2_x, 'kind'))
                    yield '</td><td><code>'
                    yield escape(t_7(t_1(l_2_x), 600))
                    yield '</code></td></tr>\n'
                l_2_x = missing
                yield '</tbody></table>\n'
            else:
                pass
                yield '<p class="small">'
                yield escape(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_timeline'))
                yield '</p>\n'
        yield '</section>\n'
    l_1_part = l_1_entities_by_type = l_1_relations = l_1_sure_notes = l_1_timeline = missing
    yield '</body>\n</html>'

blocks = {}
debug_info = '2=81&8=83&57=85&58=103&60=141&61=152&63=159&67=173&69=179&71=181&73=189&74=193&77=197&78=200&80=205&81=209&82=212&84=221&86=240&87=242&88=246&89=248&91=259&92=262&93=264&95=266&96=268&97=271&98=273&99=275&100=278&102=280&103=283&104=285&105=287&107=289&108=292&110=294&111=296&112=299&113=301&115=304&119=317&121=320&123=326&128=352&130=354&131=357&132=362&133=380&135=387&137=389&138=391&139=394&141=400&143=406&147=442&149=444&150=446&151=449&152=451&153=454&156=457&158=465&162=506&164=508&165=511&167=513&169=519&173=533&176=536&177=540&178=549&180=560&181=564&182=568&183=572&185=585&187=588&189=594&193=612&198=616&200=624&201=626&202=628&203=631&204=636&206=640&208=648&212=692&214=695&215=697&216=699&219=707&221=715&225=752&228=756&230=759&232=765&236=780'
