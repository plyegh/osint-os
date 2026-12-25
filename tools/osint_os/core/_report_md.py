# ruff: noqa
# Made by osint_os.core.report_made. Do not edit.
MADE_FROM = '714637a965d18fa98fcf40e25ba2490284740495d0c5a116da6030280b9ce775 jinja2 3.1.6'
from jinja2.runtime import LoopContext, Macro, Markup, Namespace, TemplateNotFound, TemplateReference, TemplateRuntimeError, Undefined, escape, identity, internalcode, markup_join, missing, str_join
name = 'report.md.j2'

def root(context, missing=missing, environment=environment):
    resolve = context.resolve_or_missing
    undefined = environment.undefined
    concat = environment.concat
    cond_expr_undefined = Undefined
    if 0: yield None
    l_0_report = resolve('report')
    l_0_t = resolve('t')
    l_0_case = resolve('case')
    l_0_masked = resolve('masked')
    l_0_limits = resolve('limits')
    l_0_imported = resolve('imported')
    l_0_fill = resolve('fill')
    l_0_inputs = l_0_findings_table = missing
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
        t_5 = environment.filters['ours']
    except KeyError:
        @internalcode
        def t_5(*unused):
            raise TemplateRuntimeError("No filter named 'ours' found.")
    try:
        t_6 = environment.filters['prose']
    except KeyError:
        @internalcode
        def t_6(*unused):
            raise TemplateRuntimeError("No filter named 'prose' found.")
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
    def macro(l_1_items):
        t_11 = []
        l_1_max_inputs = resolve('max_inputs')
        if l_1_items is missing:
            l_1_items = undefined("parameter 'items' was not provided", name='items')
        pass
        t_11.append(
            str(environment.finalize(t_3(context.eval_ctx, l_1_items[:(undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)], ', '))),
        )
        if (t_4(l_1_items) > (undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs)):
            pass
            t_11.extend((
                ' ',
                str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'more', n=(t_4(l_1_items) - (undefined(name='max_inputs') if l_1_max_inputs is missing else l_1_max_inputs))))),
            ))
        return concat(t_11)
    context.exported_vars.add('inputs')
    context.vars['inputs'] = l_0_inputs = Macro(environment, macro, 'inputs', ('items',), False, False, False, context.eval_ctx.autoescape)
    def macro(l_1_rows, l_1_open):
        t_12 = []
        if l_1_rows is missing:
            l_1_rows = undefined("parameter 'rows' was not provided", name='rows')
        if l_1_open is missing:
            l_1_open = undefined("parameter 'open' was not provided", name='open')
        pass
        t_12.extend((
            '| ',
            str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'finding'))),
            ' | ',
            str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'status'))),
            ' | ',
            str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'evidence'))),
            ' |\n|---|---|---|\n',
        ))
        for l_2_f in l_1_rows:
            l_2_cited = resolve('cited')
            _loop_vars = {}
            pass
            t_12.extend((
                '| ',
                str(environment.finalize(environment.getattr(l_2_f, 'text'))),
                ' | ',
            ))
            if l_1_open:
                pass
                t_12.extend((
                    str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'to_check') if (environment.getattr(l_2_f, 'severity') == 'check') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'info')))),
                    ', ',
                ))
            t_12.extend((
                str(environment.finalize(environment.getattr(l_2_f, 'status_text'))),
                ' | ',
                str(environment.finalize(context.call((undefined(name='cited') if l_2_cited is missing else l_2_cited), environment.getattr(l_2_f, 'evidence'), _loop_vars=_loop_vars))),
                ' |\n',
            ))
        l_2_f = l_2_cited = missing
        return concat(t_12)
    context.exported_vars.add('findings_table')
    context.vars['findings_table'] = l_0_findings_table = Macro(environment, macro, 'findings_table', ('rows', 'open'), False, False, False, context.eval_ctx.autoescape)
    yield '# '
    yield str(environment.finalize(t_6(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'title'))))
    yield '\n\n'
    if environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'author'):
        pass
        yield '**'
        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'author')))
        yield ':** '
        yield str(environment.finalize(t_6(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'author'))))
        yield '  \n'
    yield '**'
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'date')))
    yield ':** '
    yield str(environment.finalize(t_5(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'date'))))
    yield '  \n**'
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'case')))
    yield ':** '
    yield str(environment.finalize(t_6(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'name'))))
    yield '\n\n'
    if environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'mask'):
        pass
        yield '> **'
        yield str(environment.finalize((undefined(name='masked') if l_0_masked is missing else l_0_masked)))
        yield '** '
        yield str(environment.finalize((undefined(name='limits') if l_0_limits is missing else l_0_limits)))
        yield '\n\n'
    yield '> '
    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'untrusted')))
    yield '\n\n'
    if (undefined(name='imported') if l_0_imported is missing else l_0_imported):
        pass
        yield '> **'
        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'imported')))
        yield '.** '
        yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'imported_note', date=t_2(environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'at')))))
        if environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'missing_evidence'):
            pass
            yield ' '
            yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'missing_evidence', n=environment.getattr((undefined(name='imported') if l_0_imported is missing else l_0_imported), 'missing_evidence'))))
        yield '\n\n'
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
        l_1_files = resolve('files')
        l_1_method = resolve('method')
        l_1_scope = resolve('scope')
        l_1_generated = resolve('generated')
        l_1_audit = resolve('audit')
        _loop_vars = {}
        pass
        yield '## '
        yield str(environment.finalize(environment.getattr(l_1_loop, 'index')))
        yield '. '
        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), l_1_part)))
        yield '\n\n'
        if (l_1_part == 'summary'):
            pass
            yield str(environment.finalize((t_6(context.call(environment.getattr(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'summary'), 'strip'), _loop_vars=_loop_vars)) if context.call(environment.getattr(environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'summary'), 'strip'), _loop_vars=_loop_vars) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_summary'))))
            yield '\n\n'
            if context.call(environment.getattr(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description'), 'strip'), _loop_vars=_loop_vars):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'about_case')))
                yield '\n\n'
                yield str(environment.finalize(t_6(context.call(environment.getattr(environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'description'), 'strip'), _loop_vars=_loop_vars))))
                yield '\n\n'
        elif (l_1_part == 'findings'):
            pass
            if (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'confirmed_part')))
                yield '\n\n'
                yield str(environment.finalize(t_5(context.call((undefined(name='findings_table') if l_0_findings_table is missing else l_0_findings_table), (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed), False, _loop_vars=_loop_vars))))
                yield '\n'
            elif (undefined(name='opened') if l_1_opened is missing else l_1_opened):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'none_confirmed')))
                yield '\n\n'
            if (undefined(name='opened') if l_1_opened is missing else l_1_opened):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'open_part')))
                yield '\n\n'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'open_note')))
                yield '\n\n'
                yield str(environment.finalize(t_5(context.call((undefined(name='findings_table') if l_0_findings_table is missing else l_0_findings_table), (undefined(name='opened') if l_1_opened is missing else l_1_opened), True, _loop_vars=_loop_vars))))
                yield '\n'
            if ((not (undefined(name='confirmed') if l_1_confirmed is missing else l_1_confirmed)) and (not (undefined(name='opened') if l_1_opened is missing else l_1_opened))):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_findings')))
                yield '\n\n'
        elif (l_1_part == 'unchecked'):
            pass
            if ((undefined(name='gaps') if l_1_gaps is missing else l_1_gaps) or (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked)):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'unchecked_note')))
                yield '\n\n'
                for l_2_f in (undefined(name='gaps') if l_1_gaps is missing else l_1_gaps):
                    _loop_vars = {}
                    pass
                    yield '- '
                    yield str(environment.finalize(environment.getattr(l_2_f, 'text')))
                    yield '\n'
                l_2_f = missing
                if (undefined(name='gaps') if l_1_gaps is missing else l_1_gaps):
                    pass
                    yield '\n'
                if (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked):
                    pass
                    yield '| '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'reason')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'inputs')))
                    yield ' |\n|---|---|---|\n'
                    for l_2_u in (undefined(name='unchecked') if l_1_unchecked is missing else l_1_unchecked):
                        l_2_title = resolve('title')
                        l_2_why = resolve('why')
                        _loop_vars = {}
                        pass
                        yield '| '
                        yield str(environment.finalize((context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_u, 'module'), _loop_vars=_loop_vars) if environment.getattr(l_2_u, 'module') else '')))
                        yield ' | '
                        yield str(environment.finalize(context.call((undefined(name='why') if l_2_why is missing else l_2_why), l_2_u, _loop_vars=_loop_vars)))
                        if environment.getattr(l_2_u, 'message'):
                            pass
                            yield ' '
                            yield str(environment.finalize(t_7(environment.getattr(l_2_u, 'message'))))
                        yield ' | '
                        yield str(environment.finalize(t_5(context.call((undefined(name='inputs') if l_0_inputs is missing else l_0_inputs), environment.getattr(l_2_u, 'inputs'), _loop_vars=_loop_vars))))
                        yield ' |\n'
                    l_2_u = l_2_title = l_2_why = missing
                    yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_unchecked')))
                yield '\n\n'
        elif (l_1_part == 'notes'):
            pass
            t_13 = 1
            for l_2_n in (undefined(name='notes') if l_1_notes is missing else l_1_notes):
                _loop_vars = {}
                pass
                yield '**'
                yield str(environment.finalize(t_10(environment.getattr(l_2_n, 'ts'))))
                yield ' UTC** · '
                yield str(environment.finalize(t_9(environment.getattr(l_2_n, 'entity_id'))))
                if context.call(environment.getattr(environment.getattr(l_2_n, 'actor'), 'startswith'), 'imported:', _loop_vars=_loop_vars):
                    pass
                    yield ' · '
                    yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'from_sender')))
                yield '\n\n'
                yield str(environment.finalize(t_6(environment.getattr(l_2_n, 'text'))))
                yield '\n\n'
                t_13 = 0
            l_2_n = missing
            if t_13:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_notes')))
                yield '\n\n'
        elif (l_1_part == 'changes'):
            pass
            if (undefined(name='changes') if l_1_changes is missing else l_1_changes):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'changes_note')))
                if (environment.getattr((undefined(name='counts') if l_1_counts is missing else l_1_counts), 'changes') > t_4((undefined(name='changes') if l_1_changes is missing else l_1_changes))):
                    pass
                    yield ' '
                    yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'changes_cut', n=t_4((undefined(name='changes') if l_1_changes is missing else l_1_changes)), all=environment.getattr((undefined(name='counts') if l_1_counts is missing else l_1_counts), 'changes'), _loop_vars=_loop_vars)))
                yield '\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'time')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'about')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'change')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name')))
                yield ' |\n|---|---|---|---|\n'
                for l_2_c in (undefined(name='changes') if l_1_changes is missing else l_1_changes):
                    l_2_role_text = resolve('role_text')
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_10(environment.getattr(l_2_c, 'ts'))))
                    yield ' | '
                    yield str(environment.finalize(t_9(environment.getattr(l_2_c, 'entity_id'))))
                    yield ' | '
                    if (environment.getattr(l_2_c, 'kind') == 'changed'):
                        pass
                        yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'changed')))
                        yield ': '
                        yield str(environment.finalize((t_9(environment.getattr(l_2_c, 'subject')) if (environment.getattr(l_2_c, 'subject') != environment.getattr(l_2_c, 'entity_id')) else '')))
                        yield ' '
                        yield str(environment.finalize(environment.getattr(l_2_c, 'attr')))
                        yield ': '
                        yield str(environment.finalize(t_7(environment.getattr(l_2_c, 'old'))))
                        yield ' → '
                        yield str(environment.finalize(t_7(environment.getattr(l_2_c, 'new'))))
                    else:
                        pass
                        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), environment.getattr(l_2_c, 'kind'))))
                        yield ': '
                        yield str(environment.finalize(t_9(environment.getattr(l_2_c, 'subject'))))
                        if environment.getattr(l_2_c, 'role_detail'):
                            pass
                            yield ' ('
                            yield str(environment.finalize(context.call((undefined(name='role_text') if l_2_role_text is missing else l_2_role_text), environment.getattr(l_2_c, 'role_detail'), _loop_vars=_loop_vars)))
                            yield ')'
                    yield ' | '
                    yield str(environment.finalize(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_c, 'module'), _loop_vars=_loop_vars)))
                    yield ' |\n'
                l_2_c = l_2_role_text = l_2_title = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_changes') if (undefined(name='watched') if l_1_watched is missing else l_1_watched) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'not_watched'))))
                yield '\n\n'
        elif (l_1_part == 'evidence'):
            pass
            if (undefined(name='evidence') if l_1_evidence is missing else l_1_evidence):
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'evidence_note')))
                yield '\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'number')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'file')))
                yield ' | SHA-256 | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'size')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'retrieved')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'source')))
                yield ' |\n|---|---|---|---|---|---|\n'
                for l_2_ev in (undefined(name='evidence') if l_1_evidence is missing else l_1_evidence):
                    l_2_about = resolve('about')
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_5(environment.getattr(l_2_ev, 'number'))))
                    yield ' | '
                    yield str(environment.finalize(t_9(context.call((undefined(name='about') if l_2_about is missing else l_2_about), environment.getattr(l_2_ev, 'entity_ids'), _loop_vars=_loop_vars))))
                    yield ' '
                    yield str(environment.finalize(environment.getattr(l_2_ev, 'content_type')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_ev, 'sha256')))
                    yield ' | '
                    yield str(environment.finalize(t_8(environment.getattr(l_2_ev, 'size'))))
                    yield ' | '
                    yield str(environment.finalize(t_10(environment.getattr(l_2_ev, 'retrieved_at'))))
                    yield ' | '
                    yield str(environment.finalize(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_ev, 'module'), _loop_vars=_loop_vars)))
                    yield ' '
                    yield str(environment.finalize(environment.getattr(l_2_ev, 'url')))
                    yield ' |\n'
                l_2_ev = l_2_about = l_2_title = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_evidence')))
                yield '\n\n'
            if (undefined(name='files') if l_1_files is missing else l_1_files):
                pass
                yield '### '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'files')))
                yield '\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'file')))
                yield ' | SHA-256 | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'size')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'first_seen')))
                yield ' |\n|---|---|---|---|\n'
                for l_2_f in (undefined(name='files') if l_1_files is missing else l_1_files):
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(environment.getattr(l_2_f, 'name')))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_f, 'sha256')))
                    yield ' | '
                    yield str(environment.finalize((t_8(environment.getattr(l_2_f, 'size')) if environment.getattr(l_2_f, 'size') else '')))
                    yield ' | '
                    yield str(environment.finalize(t_10(environment.getattr(l_2_f, 'first_seen'))))
                    yield ' |\n'
                l_2_f = missing
                yield '\n'
        elif (l_1_part == 'method'):
            pass
            yield '- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'runs')))
            yield ':** '
            yield str(environment.finalize(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'runs')))
            yield '\n'
            if environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'first'):
                pass
                yield '- **'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'period')))
                yield ':** '
                yield str(environment.finalize(t_10(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'first'))))
                yield ' – '
                yield str(environment.finalize(t_10(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'last'))))
                yield '\n- **'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'network')))
                yield ':** '
                l_2_loop = missing
                for (l_2_k, l_2_n), l_2_loop in LoopContext(context.call(environment.getattr(environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'network'), 'items'), _loop_vars=_loop_vars), undefined):
                    _loop_vars = {}
                    pass
                    if (not environment.getattr(l_2_loop, 'first')):
                        pass
                        yield ', '
                    yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), str_join(('net_', l_2_k, )), n=l_2_n, _loop_vars=_loop_vars)))
                l_2_loop = l_2_k = l_2_n = missing
                yield '\n'
            yield '- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'scope')))
            yield ':** '
            yield str(environment.finalize((t_3(context.eval_ctx, (undefined(name='scope') if l_1_scope is missing else l_1_scope), ', ') if (undefined(name='scope') if l_1_scope is missing else l_1_scope) else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_scope'))))
            yield '\n- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm')))
            yield ':** '
            yield str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm_yes') if environment.getattr((undefined(name='case') if l_0_case is missing else l_0_case), 'allow_external_llm') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'llm_no'))))
            yield '\n- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'engine')))
            yield ':** '
            yield str(environment.finalize(environment.getattr((undefined(name='generated') if l_1_generated is missing else l_1_generated), 'engine')))
            yield '\n- **'
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'audit')))
            yield ':** '
            if environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'ok'):
                pass
                yield str(environment.finalize(context.call((undefined(name='fill') if l_0_fill is missing else l_0_fill), 'audit_ok', n=environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'entries'), _loop_vars=_loop_vars)))
            else:
                pass
                yield '**'
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'audit_bad')))
                yield '** '
                yield str(environment.finalize(environment.getattr((undefined(name='audit') if l_1_audit is missing else l_1_audit), 'message')))
            yield '\n\n'
            if environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'modules'):
                pass
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'check_name')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'level')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'times')))
                yield ' |\n|---|---|---|\n'
                for l_2_m in environment.getattr((undefined(name='method') if l_1_method is missing else l_1_method), 'modules'):
                    l_2_title = resolve('title')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(context.call((undefined(name='title') if l_2_title is missing else l_2_title), environment.getattr(l_2_m, 'module'), _loop_vars=_loop_vars)))
                    yield ' '
                    yield str(environment.finalize(environment.getattr(l_2_m, 'module')))
                    yield ' | '
                    yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), str_join(('level_', environment.getattr(l_2_m, 'level'), )))))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_m, 'runs')))
                    yield ' |\n'
                l_2_m = l_2_title = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_modules')))
                yield '\n\n'
    l_1_loop = l_1_part = l_1_confirmed = l_1_opened = l_1_gaps = l_1_unchecked = l_1_notes = l_1_changes = l_1_counts = l_1_watched = l_1_evidence = l_1_files = l_1_method = l_1_scope = l_1_generated = l_1_audit = missing
    for l_1_part in environment.getattr((undefined(name='report') if l_0_report is missing else l_0_report), 'appendix'):
        l_1_entities_by_type = resolve('entities_by_type')
        l_1_relations = resolve('relations')
        l_1_timeline = resolve('timeline')
        _loop_vars = {}
        pass
        yield '## '
        yield str(environment.finalize(environment.getitem((undefined(name='t') if l_0_t is missing else l_0_t), l_1_part)))
        yield '\n\n'
        if (l_1_part == 'values'):
            pass
            t_14 = 1
            for (l_2_type, l_2_items) in context.call(environment.getattr((undefined(name='entities_by_type') if l_1_entities_by_type is missing else l_1_entities_by_type), 'items'), _loop_vars=_loop_vars):
                l_2_type_name = resolve('type_name')
                _loop_vars = {}
                pass
                yield '### '
                yield str(environment.finalize(context.call((undefined(name='type_name') if l_2_type_name is missing else l_2_type_name), l_2_type, _loop_vars=_loop_vars)))
                yield ' ('
                yield str(environment.finalize(t_4(l_2_items)))
                yield ')\n\n| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'value')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'trust')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'sources')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'last_seen')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'attributes')))
                yield ' |\n|---|---|---|---|---|\n'
                for l_3_e in l_2_items:
                    l_3_gone = resolve('gone')
                    l_3_gone_text = resolve('gone_text')
                    l_3_facts = resolve('facts')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(environment.getattr(l_3_e, 'value')))
                    if (environment.getattr(l_3_e, 'id') in (undefined(name='gone') if l_3_gone is missing else l_3_gone)):
                        pass
                        yield ' ('
                        yield str(environment.finalize(context.call((undefined(name='gone_text') if l_3_gone_text is missing else l_3_gone_text), environment.getattr(l_3_e, 'id'), _loop_vars=_loop_vars)))
                        yield ')'
                    yield ' | '
                    yield str(environment.finalize((environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'analyst') if (environment.getattr(l_3_e, 'trust') == 'analyst') else environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'untrusted_by'))))
                    yield ' | '
                    yield str(environment.finalize(t_3(context.eval_ctx, environment.getattr(l_3_e, 'sources'), ', ')))
                    yield ' | '
                    yield str(environment.finalize(t_2(environment.getattr(l_3_e, 'last_seen'))))
                    yield ' | '
                    for (l_4_k, l_4_v) in context.call((undefined(name='facts') if l_3_facts is missing else l_3_facts), environment.getattr(l_3_e, 'attrs'), _loop_vars=_loop_vars):
                        _loop_vars = {}
                        pass
                        if l_4_k:
                            pass
                            yield str(environment.finalize(str_join((l_4_k, ': ', l_4_v, ))))
                            yield ' '
                        else:
                            pass
                            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'cut')))
                    l_4_k = l_4_v = missing
                    yield ' |\n'
                l_3_e = l_3_gone = l_3_gone_text = l_3_facts = missing
                yield '\n'
                t_14 = 0
            l_2_type = l_2_items = l_2_type_name = missing
            if t_14:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_entities')))
                yield '\n\n'
            yield '### '
            yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'relations')))
            yield '\n\n'
            if (undefined(name='relations') if l_1_relations is missing else l_1_relations):
                pass
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'from')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'kind')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'to')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'source')))
                yield ' |\n|---|---|---|---|\n'
                for l_2_r in (undefined(name='relations') if l_1_relations is missing else l_1_relations):
                    l_2_role_of = resolve('role_of')
                    l_2_role_text = resolve('role_text')
                    l_2_gone = resolve('gone')
                    l_2_gone_text = resolve('gone_text')
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_9(environment.getattr(l_2_r, 'src'))))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_r, 'kind')))
                    if context.call((undefined(name='role_of') if l_2_role_of is missing else l_2_role_of), environment.getattr(l_2_r, 'attrs'), _loop_vars=_loop_vars):
                        pass
                        yield ' ('
                        yield str(environment.finalize(context.call((undefined(name='role_text') if l_2_role_text is missing else l_2_role_text), context.call((undefined(name='role_of') if l_2_role_of is missing else l_2_role_of), environment.getattr(l_2_r, 'attrs'), _loop_vars=_loop_vars), _loop_vars=_loop_vars)))
                        yield ')'
                    yield ' | '
                    yield str(environment.finalize(t_9(environment.getattr(l_2_r, 'dst'))))
                    if (environment.getattr(l_2_r, 'id') in (undefined(name='gone') if l_2_gone is missing else l_2_gone)):
                        pass
                        yield ' ('
                        yield str(environment.finalize(context.call((undefined(name='gone_text') if l_2_gone_text is missing else l_2_gone_text), environment.getattr(l_2_r, 'id'), _loop_vars=_loop_vars)))
                        yield ')'
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_r, 'source')))
                    yield ' |\n'
                l_2_r = l_2_role_of = l_2_role_text = l_2_gone = l_2_gone_text = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_relations')))
                yield '\n\n'
        else:
            pass
            if (undefined(name='timeline') if l_1_timeline is missing else l_1_timeline):
                pass
                yield '| '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'time')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'event')))
                yield ' | '
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'details')))
                yield ' |\n|---|---|---|\n'
                for l_2_x in (undefined(name='timeline') if l_1_timeline is missing else l_1_timeline):
                    _loop_vars = {}
                    pass
                    yield '| '
                    yield str(environment.finalize(t_2(environment.getattr(l_2_x, 'ts'))))
                    yield ' | '
                    yield str(environment.finalize(environment.getattr(l_2_x, 'kind')))
                    yield ' | '
                    yield str(environment.finalize(t_1(l_2_x)))
                    yield ' |\n'
                l_2_x = missing
                yield '\n'
            else:
                pass
                yield str(environment.finalize(environment.getattr((undefined(name='t') if l_0_t is missing else l_0_t), 'no_timeline')))
                yield '\n\n'
    l_1_part = l_1_entities_by_type = l_1_relations = l_1_timeline = missing

blocks = {}
debug_info = '3=79&4=97&5=106&7=113&8=119&11=139&13=141&14=144&16=149&17=153&19=157&20=160&23=165&25=167&26=170&30=179&31=197&33=201&34=203&36=205&37=208&39=210&42=212&43=214&44=217&46=219&47=221&48=223&51=225&52=228&54=230&56=232&58=234&59=236&62=238&63=240&64=242&66=244&67=248&69=251&72=254&73=257&75=263&76=269&81=283&84=285&85=288&86=292&89=300&92=306&95=308&96=310&97=312&100=318&102=326&103=332&107=364&110=366&111=368&112=370&114=372&116=382&117=388&121=408&124=410&125=413&127=415&129=421&130=425&134=435&135=438&136=442&137=445&138=451&141=464&142=468&143=472&144=476&147=488&148=491&150=497&151=502&155=514&160=517&161=524&163=526&164=529&165=534&167=538&169=548&170=555&174=586&177=589&179=591&180=594&182=602&183=610&187=632&191=636&192=639&194=645&195=649&199=659'
